"""FastAPI entry point, REST endpoints, and authenticated WebSocket streaming for SwarmTrap."""

import asyncio
import hmac
import json
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Annotated, Literal, Optional, Set, Union

from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from backend.config import CONFIG
from backend.ebpf.loader import get_packet_interceptor
from backend.simulator.red_team_bot import RedTeamBot
from backend.swarm.orchestrator import SwarmOrchestrator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("swarmtrap.server")

ScenarioName = Literal[
    "NMAP_SYN_STORM",
    "CVE_EXPLOIT_CHAIN",
    "APT_LATERAL_MOVEMENT",
    "MANUAL_BITE",
]

MAX_CONCURRENT_ATTACKS = max(1, int(os.environ.get("SWARMTRAP_MAX_ATTACK_TASKS", "5")))

# Global simulator instances
interceptor = get_packet_interceptor()
orchestrator = SwarmOrchestrator(interceptor=interceptor)
bot = RedTeamBot(orchestrator=orchestrator)

# Active WebSocket clients and tracked attack simulation tasks
active_connections: Set[WebSocket] = set()
active_attack_tasks: Set[asyncio.Task] = set()


class ConcurrencyLimitError(RuntimeError):
    """Raised when active simulated attack tasks exceed the configured limit."""


def get_allowed_origins() -> list[str]:
    """Read explicit CORS allowed origins from SWARMTRAP_CORS_ORIGINS."""
    raw = os.environ.get(
        "SWARMTRAP_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )
    origins = [origin.strip() for origin in raw.split(",") if origin.strip()]
    return origins or ["http://localhost:5173"]


def get_configured_api_token() -> str:
    """Return configured API token; empty string means fail-closed."""
    return os.environ.get("SWARMTRAP_API_TOKEN", "").strip()


def _extract_bearer_or_key(
    authorization: Optional[str],
    x_api_key: Optional[str],
    query_token: Optional[str] = None,
) -> Optional[str]:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    if query_token and query_token.strip():
        return query_token.strip()
    return None


def verify_api_token(provided: Optional[str]) -> tuple[bool, int, str]:
    """Verify API token in constant time (fail-closed if unconfigured)."""
    expected = get_configured_api_token()
    if not expected:
        return False, status.HTTP_503_SERVICE_UNAVAILABLE, "SWARMTRAP_API_TOKEN is not configured"
    if not provided or not hmac.compare_digest(provided, expected):
        return False, status.HTTP_401_UNAUTHORIZED, "Invalid or missing API token"
    return True, status.HTTP_200_OK, "OK"


async def require_http_token(request: Request) -> None:
    """FastAPI dependency protecting mutating REST endpoints."""
    provided = _extract_bearer_or_key(
        authorization=request.headers.get("authorization"),
        x_api_key=request.headers.get("x-api-key"),
    )
    ok, code, detail = verify_api_token(provided)
    if not ok:
        headers = {"WWW-Authenticate": "Bearer"} if code == status.HTTP_401_UNAUTHORIZED else None
        raise HTTPException(status_code=code, detail=detail, headers=headers)


def _on_attack_task_done(task: asyncio.Task) -> None:
    active_attack_tasks.discard(task)
    if not task.cancelled():
        exc = task.exception()
        if exc is not None:
            logger.error("Simulated attack task failed: %s", exc)


def spawn_attack_task(scenario: str, target_node: Optional[str] = None) -> asyncio.Task:
    """Launch and track an attack simulation task under the global concurrency cap."""
    if len(active_attack_tasks) >= MAX_CONCURRENT_ATTACKS:
        raise ConcurrencyLimitError(
            f"Maximum concurrent attack simulations reached ({MAX_CONCURRENT_ATTACKS})"
        )
    task = asyncio.create_task(bot.run_scenario(scenario, target_node))
    active_attack_tasks.add(task)
    task.add_done_callback(_on_attack_task_done)
    return task


async def cancel_active_attacks() -> None:
    """Cancel all tracked attack simulation tasks and wait for cleanup."""
    pending = list(active_attack_tasks)
    for task in pending:
        task.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    active_attack_tasks.clear()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager to run background loops and cancel pending tasks cleanly."""
    orchestrator.start_background_tasks()
    broadcaster_task = asyncio.create_task(state_broadcast_loop())
    logger.info("SwarmTrap simulator engine and broadcaster active.")
    try:
        yield
    finally:
        broadcaster_task.cancel()
        await asyncio.gather(broadcaster_task, return_exceptions=True)
        await cancel_active_attacks()
        await orchestrator.stop_background_tasks()
        logger.info("SwarmTrap backend shutdown complete.")


app = FastAPI(
    title="SwarmTrap: Interactive MTD Honeynet Simulator",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)


class AttackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: ScenarioName = "CVE_EXPLOIT_CHAIN"
    target_node: Optional[str] = Field(default=None, min_length=1, max_length=64)


class DecayConfigRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decay_rate: float = Field(..., ge=0.01, le=1.0, allow_inf_nan=False)


class LaunchAttackCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: Literal["LAUNCH_SIMULATED_ATTACK"]
    scenario: ScenarioName = "CVE_EXPLOIT_CHAIN"
    target_node: Optional[str] = Field(default=None, min_length=1, max_length=64)


class ResetSwarmCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: Literal["RESET_SWARM"]


class ManualBiteCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: Literal["MANUAL_BITE"]
    target_node: str = Field(default="node-01", min_length=1, max_length=64)


class SetPheromoneDecayCommand(BaseModel):
    model_config = ConfigDict(extra="forbid")

    command: Literal["SET_PHEROMONE_DECAY"]
    decay_rate: float = Field(..., ge=0.01, le=1.0, allow_inf_nan=False)


WsCommand = Annotated[
    Union[
        LaunchAttackCommand,
        ResetSwarmCommand,
        ManualBiteCommand,
        SetPheromoneDecayCommand,
    ],
    Field(discriminator="command"),
]
WS_COMMAND_ADAPTER = TypeAdapter(WsCommand)


async def broadcast_json(data: dict) -> None:
    """Broadcast JSON message to all active WebSocket clients."""
    if not active_connections:
        return
    dead_connections = set()
    message_str = json.dumps(data)
    for ws in list(active_connections):
        try:
            await ws.send_text(message_str)
        except Exception:
            dead_connections.add(ws)

    for dead_ws in dead_connections:
        active_connections.discard(dead_ws)


async def state_broadcast_loop() -> None:
    """Stream SWARM_STATE_SYNC at 2Hz during active attacks and 1Hz while idle."""
    while True:
        try:
            now = time.time()
            is_active = (now - orchestrator.last_attacker_activity) < CONFIG.ACTIVE_WINDOW_SEC
            rate = CONFIG.BROADCAST_ACTIVE_HZ if is_active else CONFIG.BROADCAST_IDLE_HZ
            sleep_interval = 1.0 / rate

            if active_connections:
                state_sync = orchestrator.get_state_sync()
                await broadcast_json(state_sync)

            await asyncio.sleep(sleep_interval)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error("Error in state broadcast loop: %s", e)
            await asyncio.sleep(1.0)


# REST Endpoints


@app.get("/health")
async def health_check():
    return {
        "status": "healthy",
        "interceptor_mode": interceptor.mode,
        "nodes_count": len(orchestrator.nodes),
        "bubble_count": orchestrator.bubble_count,
    }


@app.get("/api/status")
async def get_status():
    return orchestrator.get_state_sync()


@app.get("/api/qtable")
async def get_qtable():
    return orchestrator.rl_agent.get_q_matrix()


@app.post("/api/attack", dependencies=[Depends(require_http_token)])
async def trigger_attack(req: AttackRequest):
    try:
        spawn_attack_task(req.scenario, req.target_node)
    except ConcurrencyLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=str(exc),
        ) from exc
    return {"status": "attack_launched", "scenario": req.scenario}


@app.post("/api/reset", dependencies=[Depends(require_http_token)])
async def reset_swarm():
    await cancel_active_attacks()
    orchestrator.reset_swarm()
    sync = orchestrator.get_state_sync()
    await broadcast_json(sync)
    return {"status": "swarm_reset"}


@app.post("/api/decay", dependencies=[Depends(require_http_token)])
async def update_decay_rate(req: DecayConfigRequest):
    rate = orchestrator.set_pheromone_decay_rate(req.decay_rate)
    await broadcast_json(orchestrator.get_state_sync())
    return {"status": "decay_updated", "pheromone_decay_rate": rate}


# WebSocket Endpoint


@app.websocket("/ws/swarm")
async def websocket_swarm_endpoint(websocket: WebSocket):
    provided = _extract_bearer_or_key(
        authorization=websocket.headers.get("authorization"),
        x_api_key=websocket.headers.get("x-api-key"),
        query_token=websocket.query_params.get("token"),
    )
    ok, _code, reason = verify_api_token(provided)
    await websocket.accept()
    if not ok:
        await websocket.close(code=1008, reason=reason)
        return

    active_connections.add(websocket)
    logger.info("WebSocket client connected. Total clients: %d", len(active_connections))

    # 1. Send immediate state sync
    init_state = orchestrator.get_state_sync()
    await websocket.send_text(json.dumps(init_state))

    # 2. Subscribe to instant event stream
    event_queue = orchestrator.subscribe_events()

    async def forward_events():
        while True:
            try:
                event = await event_queue.get()
                await websocket.send_text(json.dumps(event))
            except asyncio.CancelledError:
                break
            except Exception:
                break

    forward_task = asyncio.create_task(forward_events())

    try:
        while True:
            raw_text = await websocket.receive_text()
            try:
                payload = json.loads(raw_text)
                cmd = WS_COMMAND_ADAPTER.validate_python(payload)

                if isinstance(cmd, LaunchAttackCommand):
                    spawn_attack_task(cmd.scenario, cmd.target_node)

                elif isinstance(cmd, ResetSwarmCommand):
                    await cancel_active_attacks()
                    orchestrator.reset_swarm()
                    await broadcast_json(orchestrator.get_state_sync())

                elif isinstance(cmd, ManualBiteCommand):
                    spawn_attack_task("MANUAL_BITE", cmd.target_node)

                elif isinstance(cmd, SetPheromoneDecayCommand):
                    orchestrator.set_pheromone_decay_rate(cmd.decay_rate)
                    await broadcast_json(orchestrator.get_state_sync())

            except json.JSONDecodeError:
                await websocket.send_text(
                    json.dumps({"type": "ERROR", "detail": "Invalid JSON payload"})
                )
            except (ValidationError, ValueError) as exc:
                await websocket.send_text(
                    json.dumps({"type": "ERROR", "detail": f"Invalid command payload: {exc}"})
                )
            except ConcurrencyLimitError as exc:
                await websocket.send_text(
                    json.dumps({"type": "ERROR", "detail": str(exc)})
                )

    except WebSocketDisconnect:
        logger.info("WebSocket client disconnected.")
    finally:
        active_connections.discard(websocket)
        orchestrator.unsubscribe_events(event_queue)
        forward_task.cancel()
        await asyncio.gather(forward_task, return_exceptions=True)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
