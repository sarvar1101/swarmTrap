"""Unit and integration tests for SwarmTrap simulator."""

import asyncio
import json
import typing
import pytest
from fastapi.testclient import TestClient
from httpx import AsyncClient, ASGITransport

import backend.main as main_mod
from backend.config import CONFIG
from backend.ebpf.loader import UserspacePacketInterceptor
from backend.main import app, active_attack_tasks, orchestrator
from backend.rl_engine.agent import RlMtdAgent
from backend.rl_engine.mitre_mapper import MitreMapper
from backend.simulator.red_team_bot import RedTeamBot
from backend.swarm.decoys import DecoyEngine
from backend.swarm.orchestrator import SwarmOrchestrator


def test_packet_interceptor_nat():
    """Verify Userspace packet interceptor correctly computes hashes and applies NAT mutations."""
    interceptor = UserspacePacketInterceptor()
    interceptor.set_mutation("10.200.1.5", 80, "10.200.99.10", 8080)

    pkt1 = interceptor.process_packet(
        src_ip="192.168.1.100",
        dst_ip="10.200.1.2",
        src_port=50000,
        dst_port=80,
        tcp_flags=0x02,
    )
    assert not pkt1.is_redirected
    assert pkt1.is_syn_burst
    assert pkt1.mutated_dst_ip == "10.200.1.2"

    pkt2 = interceptor.process_packet(
        src_ip="192.168.1.100",
        dst_ip="10.200.1.5",
        src_port=50000,
        dst_port=80,
        tcp_flags=0x18,
        payload=b"GET / HTTP/1.1\r\n\r\n",
    )
    assert pkt2.is_redirected
    assert pkt2.mutated_dst_ip == "10.200.99.10"
    assert pkt2.mutated_dst_port == 8080
    assert pkt2.payload_hash != 0


def test_mitre_mapper_classification():
    """Verify MITRE TTP classification across attack stages."""
    ttp_recon = MitreMapper.classify_payload("SYN scan", 80, tcp_flags=0x02)
    assert ttp_recon.id == "T1595.001"
    assert ttp_recon.stage == 0

    ttp_cve = MitreMapper.classify_payload("GET /cgi-bin/.%2e/%2e%2e/bin/sh HTTP/1.1", 80, 0x18)
    assert ttp_cve.id == "T1190"
    assert ttp_cve.stage == 2

    ttp_creds = MitreMapper.classify_payload("cat /icons/.%2e/%2e%2e/etc/passwd", 80, 0x18)
    assert ttp_creds.stage == 2

    ttp_pivot = MitreMapper.classify_payload("ssh 10.200.1.28 OPENSSH PRIVATE KEY", 22, 0x18)
    assert ttp_pivot.id == "T1021.004"
    assert ttp_pivot.stage == 3


def test_rl_agent_q_learning():
    """Verify RL agent action selection and Q-table Bellman updates."""
    agent = RlMtdAgent()
    state = "EXPLOIT_WEB_HIGH"
    act_idx, act_name, _initial_q = agent.select_action(state)

    assert 0 <= act_idx < len(agent.ACTIONS)
    assert act_name in agent.ACTIONS

    next_state = "LATERAL_DB_HIGH"
    new_q = agent.update(state, act_idx, reward=15.0, next_state_name=next_state)
    assert new_q > 0.0

    q_matrix = agent.get_q_matrix()
    assert "states" in q_matrix
    assert "actions" in q_matrix
    assert "matrix" in q_matrix
    assert len(q_matrix["matrix"]) > 0


def test_orchestrator_pheromone_and_bubble():
    """Verify bite triggers pheromone spike, neighbor cascade, and deception bubble isolation."""
    orch = SwarmOrchestrator()
    target_id = "node-01"
    target_node = orch.nodes[target_id]
    neighbors = list(orch.adjacency[target_id])

    assert target_node.pheromone_level == 0.0
    for n_id in neighbors:
        assert orch.nodes[n_id].pheromone_level == 0.0

    event = orch.process_bite(
        src_ip="192.168.99.105",
        target_node_id=target_id,
        port=80,
        payload="GET /cgi-bin/.%2e/%2e%2e/bin/sh HTTP/1.1\r\n\r\n",
        tcp_flags=0x18,
    )

    assert target_node.pheromone_level == 1.0
    for n_id in neighbors:
        assert orch.nodes[n_id].pheromone_level >= 0.59

    assert event["type"] == "SWARM_EVENT"
    assert event["target_node"] == target_id
    assert event["mitre_ttp"]["id"] == "T1190"
    assert "rl_decision" in event
    assert event["rl_decision"]["action"] in [
        "SHUFFLE_TOPOLOGY",
        "MORPH_SERVICE_BANNER",
        "ISOLATE_IN_BUBBLE",
        "INJECT_TARPIT_DELAY",
        "PLANT_HONEY_TOKEN",
    ]

    sync = orch.get_state_sync()
    assert sync["type"] == "SWARM_STATE_SYNC"
    assert sync["metrics"]["active_nodes"] >= 36
    assert len(sync["nodes"]) >= 36
    assert len(sync["links"]) > 0


def test_orchestrator_instance_decay_rate():
    """Decay rate lives on orchestrator instance state and validates bounds."""
    orch_a = SwarmOrchestrator()
    orch_b = SwarmOrchestrator()

    orch_a.set_pheromone_decay_rate(0.25)
    assert orch_a.pheromone_decay_rate == 0.25
    assert orch_b.pheromone_decay_rate == CONFIG.DEFAULT_PHEROMONE_DECAY_RATE

    with pytest.raises(ValueError):
        orch_a.set_pheromone_decay_rate(0.001)
    with pytest.raises(ValueError):
        orch_a.set_pheromone_decay_rate(1.5)


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_fastapi_rest_auth_and_limits(monkeypatch):
    """Verify REST endpoints, token auth, CORS headers, and task concurrency limits."""
    transport = ASGITransport(app=app)

    # 1. Fail-closed when SWARMTRAP_API_TOKEN is unset
    monkeypatch.delenv("SWARMTRAP_API_TOKEN", raising=False)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res_unconf = await client.post("/api/attack", json={"scenario": "NMAP_SYN_STORM"})
        assert res_unconf.status_code == 503

    # 2. Configure token and test auth + CORS + limits
    monkeypatch.setenv("SWARMTRAP_API_TOKEN", "test-secret-token")
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res_health = await client.get("/health", headers={"Origin": "http://localhost:5173"})
        assert res_health.status_code == 200
        assert res_health.headers.get("access-control-allow-origin") == "http://localhost:5173"

        res_bad_cors = await client.get("/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in res_bad_cors.headers

        res_status = await client.get("/api/status")
        assert res_status.status_code == 200
        assert res_status.json()["type"] == "SWARM_STATE_SYNC"

        res_q = await client.get("/api/qtable")
        assert res_q.status_code == 200
        assert "matrix" in res_q.json()

        # Unauthenticated / wrong token rejected
        res_no_auth = await client.post("/api/attack", json={"scenario": "NMAP_SYN_STORM"})
        assert res_no_auth.status_code == 401

        res_wrong = await client.post(
            "/api/reset", headers={"Authorization": "Bearer wrong-token"}
        )
        assert res_wrong.status_code == 401

        # Authenticated attack & concurrency cap
        monkeypatch.setattr(main_mod, "MAX_CONCURRENT_ATTACKS", 1)

        async def slow_scenario(*_args, **_kwargs):
            await asyncio.sleep(5)
            return {"status": "COMPLETED"}

        monkeypatch.setattr(main_mod.bot, "run_scenario", slow_scenario)

        res_atk = await client.post(
            "/api/attack",
            json={"scenario": "NMAP_SYN_STORM"},
            headers={"X-API-Key": "test-secret-token"},
        )
        assert res_atk.status_code == 200
        assert len(active_attack_tasks) == 1

        res_limit = await client.post(
            "/api/attack",
            json={"scenario": "NMAP_SYN_STORM"},
            headers={"Authorization": "Bearer test-secret-token"},
        )
        assert res_limit.status_code == 429

        res_reset = await client.post(
            "/api/reset",
            headers={"X-API-Key": "test-secret-token"},
        )
        assert res_reset.status_code == 200
        await asyncio.sleep(0)
        assert len(active_attack_tasks) == 0


def test_websocket_auth_and_pydantic_validation(monkeypatch):
    """Verify WebSocket token auth, Pydantic command validation, and bounds checks."""
    monkeypatch.setenv("SWARMTRAP_API_TOKEN", "ws-secret-token")

    with TestClient(app) as client:
        # 1. Missing/invalid token closes with 1008
        with client.websocket_connect("/ws/swarm?token=wrong") as ws:
            msg = ws.receive()
            assert msg["type"] == "websocket.close"
            assert msg["code"] == 1008

        # 2. Valid token streams initial SWARM_STATE_SYNC and validates commands
        with client.websocket_connect("/ws/swarm?token=ws-secret-token") as ws:
            init_frame = ws.receive_json()
            assert init_frame["type"] == "SWARM_STATE_SYNC"

            # Invalid JSON
            ws.send_text("{bad-json")
            err1 = ws.receive_json()
            assert err1["type"] == "ERROR"

            # Out-of-bounds decay_rate
            ws.send_json({"command": "SET_PHEROMONE_DECAY", "decay_rate": 2.5})
            err2 = ws.receive_json()
            assert err2["type"] == "ERROR"

            # Unknown command
            ws.send_json({"command": "DROP_TABLE"})
            err3 = ws.receive_json()
            assert err3["type"] == "ERROR"

            # Valid decay rate updates orchestrator instance state
            ws.send_json({"command": "SET_PHEROMONE_DECAY", "decay_rate": 0.15})
            sync_decay = ws.receive_json()
            assert sync_decay["type"] == "SWARM_STATE_SYNC"
            assert sync_decay["pheromone_decay_rate"] == 0.15
            ws.send_json({"command": "RESET_SWARM"})
            sync_after = ws.receive_json()
            assert sync_after["type"] == "SWARM_STATE_SYNC"
            assert orchestrator.pheromone_decay_rate == 0.15


def test_decoy_engine_json_and_redis_resp():
    """Verify DecoyEngine type hints, valid SQLi JSON, and exact Redis RESP byte lengths."""
    hints = typing.get_type_hints(DecoyEngine.get_http_response)
    assert "return" in hints

    status_code, _headers, body = DecoyEngine.get_http_response(
        "/api/login?u=admin' UNION SELECT 1--", {}, ""
    )
    assert status_code == 200
    parsed = json.loads(body)
    assert parsed["status"] == "success"
    assert isinstance(parsed["results"], list) and len(parsed["results"]) > 0

    redis_info = DecoyEngine.get_redis_response("INFO")
    header, rest = redis_info.split("\r\n", 1)
    declared_len = int(header.lstrip("$"))
    assert rest.endswith("\r\n")
    payload = rest[:-2]
    assert len(payload.encode("utf-8")) == declared_len


def test_orchestrator_dwell_time_unique_ips_and_reset_drain(monkeypatch):
    """Verify dwell time persists past 30s idle, IPs stay unique, and reset drains queues."""
    import backend.swarm.orchestrator as orch_mod

    fake_now = [1000.0]
    monkeypatch.setattr(orch_mod.time, "time", lambda: fake_now[0])

    orch = SwarmOrchestrator()
    q = orch.subscribe_events()

    evt1 = orch.process_bite("192.168.1.50", "node-01", 80, "SYN", tcp_flags=0x02)
    assert "timestamp" in evt1
    assert not q.empty()

    fake_now[0] = 1012.5
    orch.process_bite("192.168.1.50", "node-01", 80, "GET /cgi-bin/.%2e/bin/sh", tcp_flags=0x18)

    # Advance past the 30s idle window: dwell time must remain 12.5s, not drop to 0.0
    fake_now[0] = 1050.0
    sync = orch.get_state_sync()
    assert sync["metrics"]["attacker_dwell_time_sec"] == 12.5
    assert sync["pheromone_decay_rate"] == CONFIG.DEFAULT_PHEROMONE_DECAY_RATE

    # Trigger repeated shuffles & bubble isolations and confirm IP uniqueness
    for i in range(1, 12):
        node = orch.nodes[f"node-{i:02d}"]
        orch._execute_mutation("SHUFFLE_TOPOLOGY", node, list(orch.adjacency[node.id]), MitreMapper.classify_payload("SYN", 80), "1.2.3.4", 80)
        orch._isolate_node_in_bubble(node)

    all_ips = [n.ip for n in orch.nodes.values()]
    assert len(all_ips) == len(set(all_ips))

    # Reset clears queued events and restores clean idle state
    orch.reset_swarm()
    assert q.empty()
    assert orch.last_attacker_activity == 0.0
    assert orch.get_state_sync()["metrics"]["attacker_dwell_time_sec"] == 0.0


@pytest.mark.anyio
async def test_rest_decay_endpoint_and_concurrent_bot_state(monkeypatch):
    """Verify POST /api/decay auth/validation and concurrent RedTeamBot running state."""
    monkeypatch.setenv("SWARMTRAP_API_TOKEN", "decay-secret")
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res_unauth = await client.post("/api/decay", json={"decay_rate": 0.2})
        assert res_unauth.status_code == 401

        res_bad = await client.post(
            "/api/decay",
            json={"decay_rate": 2.0},
            headers={"X-API-Key": "decay-secret"},
        )
        assert res_bad.status_code == 422

        res_ok = await client.post(
            "/api/decay",
            json={"decay_rate": 0.2},
            headers={"X-API-Key": "decay-secret"},
        )
        assert res_ok.status_code == 200
        assert res_ok.json()["pheromone_decay_rate"] == 0.2
        assert orchestrator.pheromone_decay_rate == 0.2

    # Concurrent RedTeamBot scenarios preserve is_running until all finish
    bot = RedTeamBot(orchestrator=SwarmOrchestrator())
    gate = asyncio.Event()

    async def slow_manual(_target=None):
        await gate.wait()
        return {"status": "COMPLETED"}

    monkeypatch.setattr(bot, "scenario_manual_bite", slow_manual)
    t1 = asyncio.create_task(bot.run_scenario("MANUAL_BITE", "node-01"))
    t2 = asyncio.create_task(bot.run_scenario("MANUAL_BITE", "node-02"))
    await asyncio.sleep(0)
    assert bot.is_running is True

    gate.set()
    await asyncio.gather(t1, t2)
    assert bot.is_running is False
