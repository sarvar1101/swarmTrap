"""End-to-End verification script for authenticated FastAPI WebSocket streaming and Swarm state."""

import asyncio
import json
import os
import sys
import websockets
import httpx


async def verify():
    token = os.environ.get("SWARMTRAP_API_TOKEN", "").strip()
    if not token:
        print("Error: set SWARMTRAP_API_TOKEN environment variable before running verify_e2e.py")
        sys.exit(1)

    base_http = "http://127.0.0.1:8000"
    base_ws = f"ws://127.0.0.1:8000/ws/swarm?token={token}"

    print("[*] Checking REST /health endpoint...")
    async with httpx.AsyncClient() as client:
        res = await client.get(f"{base_http}/health")
        assert res.status_code == 200, f"Expected 200, got {res.status_code}"
        data = res.json()
        print(f"[+] /health OK: {data}")

        res_q = await client.get(f"{base_http}/api/qtable")
        assert res_q.status_code == 200
        print(f"[+] /api/qtable OK: {len(res_q.json()['states'])} states, {len(res_q.json()['actions'])} actions")

    print("[*] Connecting to WebSocket /ws/swarm...")
    async with websockets.connect(base_ws) as ws:
        msg_str = await asyncio.wait_for(ws.recv(), timeout=5.0)
        sync_msg = json.loads(msg_str)
        assert sync_msg["type"] == "SWARM_STATE_SYNC", f"Expected SWARM_STATE_SYNC, got {sync_msg.get('type')}"
        print(f"[+] Received SWARM_STATE_SYNC with {len(sync_msg['nodes'])} nodes, {len(sync_msg['links'])} links")

        print("[*] Sending LAUNCH_SIMULATED_ATTACK via WebSocket...")
        cmd = {
            "command": "LAUNCH_SIMULATED_ATTACK",
            "scenario": "CVE_EXPLOIT_CHAIN",
            "target_node": "node-02",
        }
        await ws.send(json.dumps(cmd))

        events_received = 0
        syncs_received = 0
        timeout = 8.0
        start_time = asyncio.get_event_loop().time()

        while asyncio.get_event_loop().time() - start_time < timeout:
            try:
                raw = await asyncio.wait_for(ws.recv(), timeout=2.0)
                frame = json.loads(raw)
                if frame["type"] == "SWARM_EVENT":
                    events_received += 1
                    print(
                        f"    [EVENT {events_received}] {frame['mitre_ttp']['id']} "
                        f"({frame['mitre_ttp']['name']}) -> Action: {frame['rl_decision']['action']}"
                    )
                elif frame["type"] == "SWARM_STATE_SYNC":
                    syncs_received += 1
            except asyncio.TimeoutError:
                break

        print(f"[+] Received {events_received} SWARM_EVENT frames and {syncs_received} SWARM_STATE_SYNC frames.")
        assert events_received > 0, "Failed: No SWARM_EVENT frames received over WebSocket"
        assert syncs_received > 0, "Failed: No SWARM_STATE_SYNC updates received over WebSocket"

    print("\n[SUCCESS] Authenticated FastAPI WebSocket backend verified!")


if __name__ == "__main__":
    asyncio.run(verify())
