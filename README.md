# SwarmTrap

**Interactive Moving-Target Defense (MTD) honeynet simulator** combining a 36-node small-world mesh, userspace NAT/packet telemetry (plus an experimental eBPF/XDP C reference filter), MITRE ATT&CK payload classification, and an online tabular Q-learning policy engine—streamed to a custom HiDPI Canvas 2D and lazy-loaded WebGL 3D operator console.

---

## Problem & Design Thesis

Static honeypots fail quickly: automated scanners fingerprint fixed banners, ports, and network layouts in seconds and move on. **SwarmTrap** models an adaptive honeynet simulator where each micro-node emits bio-inspired pheromone signals when probed, alerting its neighbors and giving a reinforcement-learning agent sub-second control over simulated topology, service personas, and quarantine boundaries.

```mermaid
flowchart LR
    P[Red-Team Simulator] -->|Simulated Probes| X[Userspace Packet / NAT Interceptor]
    X -->|PacketEvent| M[MITRE ATT&CK Mapper]
    X -->|mutation_map lookup| N[36-Node Small-World Mesh]
    M -->|State tuple| R[Q-Learning Policy Engine]
    R -->|Shuffle · Morph · Bubble · Tarpit · Token| N
    N -->|1-2 Hz Sync + Instant Events| UI[Canvas 2D / WebGL 3D Console]
```

---

## Architecture & Engineering Decisions

### 1. Small-World Topology & Pheromone Cascade (`backend/swarm/orchestrator.py`)
- **Tiered Watts-Strogatz Graph:** Initializes `36` micro-nodes (`10.200.1.1`–`10.200.1.36`) across three security zones—**DMZ** (`node-01`–`node-12`), **App Tier** (`node-13`–`node-26`), and **Crown Jewel** (`node-27`–`node-36`)—wired with `k = 4` nearest neighbors and `β = 0.2` random rewiring to balance local clustering with short lateral paths.
- **Pheromone Propagation & Instance State:** Direct probes spike a node's pheromone to `1.0` and cascade `+0.6` to 1-hop neighbors, shifting adjacent nodes to `PROBED` before an AsyncIO background loop decays signals using per-orchestrator `pheromone_decay_rate` state (`0.05/s` default, bounded to `0.01–1.0`).
- **Dynamic Deception Bubbles:** When the policy engine isolates a compromised host (`ISOLATE_IN_BUBBLE`), the orchestrator severs all links to healthy production nodes, spawns `4–6` interconnected `BUBBLE_DECOY` satellites (`10.200.99.x`), enforces a global cap (`MAX_ACTIVE_DECOYS = 15`) via FIFO pruning, and installs NAT redirects into the packet interceptor.

### 2. Packet Interception & Simulation Pipeline (`backend/ebpf/`)
- **`UserspacePacketInterceptor` (`loader.py`):** Performs active in-memory packet inspection, djb2 payload hashing, SYN-burst detection, and `(dst_ip, dst_port) -> (mutated_ip, mutated_port)` NAT mutation tracking for the simulator.
- **Experimental XDP Reference (`swarm_xdp.c`):** Includes an experimental C XDP program (`BPF_HASH(mutation_map, ..., 1024)` and `BPF_PERF_OUTPUT(events)`) as an unverified prototype; real kernel attachment, incremental IP/TCP checksum recalculation, and stateful conntrack are intentionally not enabled.

### 3. Online Q-Learning Policy & MITRE Classification (`backend/rl_engine/`)
- **State Space (`32 × 5`):** Encodes incoming probes into `32` discrete states (`4` kill-chain stages × `4` service profiles × `2` aggression levels) via `MitreMapper` (`T1595`, `T1190`, `T1552`, `T1021`, `T1053`) and selects among `5` MTD actions:
  1. `SHUFFLE_TOPOLOGY` — rotates virtual IPs and exposed ports across 1-hop uncompromised neighbors
  2. `MORPH_SERVICE_BANNER` — swaps the active persona to high-interaction CVE bait
  3. `ISOLATE_IN_BUBBLE` — severs production links and traps the session inside a synthetic decoy mesh
  4. `INJECT_TARPIT_DELAY` — injects `400–1200ms` protocol delay to stall automated tooling
  5. `PLANT_HONEY_TOKEN` — plants synthetic AWS/SSH credentials (`decoys.py`) pointing to decoy traps
- **Reward Shaping:** Updates `Q(s, a)` online (`α = 0.1`, `γ = 0.9`, `ε` decaying `0.25 → 0.05`) using `+15` for novel TTPs captured, `+5` for sustained dwell inside a deception bubble, and `-20` if an unquarantined Crown Jewel node is reached.

### 4. Authenticated API & Task Lifecycle (`backend/main.py`)
- **Fail-Closed Token Auth:** Mutating REST routes (`POST /api/attack`, `POST /api/reset`) and `WS /ws/swarm` require `SWARMTRAP_API_TOKEN` via `Authorization: Bearer`, `X-API-Key`, or `?token=` query parameter (constant-time `hmac.compare_digest` verification).
- **Strict Pydantic Command Schemas & Concurrency Control:** All incoming WebSocket commands are validated via a discriminated Pydantic `TypeAdapter` (`decay_rate` bounded to `0.01–1.0`, extra fields forbidden). Simulated attack tasks are tracked in `active_attack_tasks`, bounded by `SWARMTRAP_MAX_ATTACK_TASKS` (default `5`), and cancelled on shutdown or reset.
- **Explicit CORS Policy:** Allowed origins are read from `SWARMTRAP_CORS_ORIGINS` (defaulting to `http://localhost:5173,http://127.0.0.1:5173`).

### 5. High-FPS Real-Time Console (`frontend/src/`)
- **Structural vs. Telemetry Diffing (`useSwarmSocket.ts`):** Mutates node statuses, pheromones, and link intensities in-place while advancing `topologyVersion` only when nodes or edges are added/removed—eliminating simulation reheating on `2 Hz` WebSocket sync frames and debouncing `/api/qtable` polls during event bursts.
- **Custom HiDPI Canvas 2D Engine (`SwarmGraph.tsx`):** Renders the three security tiers as an organized honeycomb lattice with radial decoy cocoons, neighbor-isolating hover focus, pan/zoom/drag, and an idle-sleep loop (`0%` CPU when no nodes are active).
- **Code-Split 3D WebGL View (`ForceGraph3DView.tsx`):** Lazy-loads `react-force-graph-3d` and Three.js only when toggled (`~191 kB` initial JS bundle; `~60 kB` gzipped) and pools `SphereGeometry` / `MeshLambertMaterial` instances by status to avoid GPU object churn.

---

## Project Layout

```text
├── backend/
│   ├── pyproject.toml            # Package metadata, runtime deps & [dev] extras
│   ├── config.py                 # Immutable topology, pheromone, bubble & RL defaults
│   ├── main.py                   # FastAPI REST/WS server, token auth, Pydantic schemas & task tracking
│   ├── ebpf/
│   │   ├── swarm_xdp.c           # Experimental XDP C reference filter (not wired to live NICs)
│   │   └── loader.py             # UserspacePacketInterceptor + optional BCC loader stub
│   ├── rl_engine/
│   │   ├── agent.py              # 32x5 tabular Q-learning MTD policy engine
│   │   └── mitre_mapper.py       # Payload/port/flag -> MITRE ATT&CK classifier
│   ├── swarm/
│   │   ├── orchestrator.py       # Watts-Strogatz mesh, pheromone cascade, bubble quarantine
│   │   ├── node.py               # MicroNode state machine & protocol emulators
│   │   └── decoys.py             # Synthetic HTTP/SSH/Redis/PostgreSQL CVE & credential bait
│   └── simulator/
│       └── red_team_bot.py       # Multi-stage adversary emulator (SYN storm, RCE, APT pivot)
├── frontend/src/
│   ├── hooks/useSwarmSocket.ts   # Authenticated WS client, throttled sync & tier layout
│   └── components/
│       ├── SwarmGraph.tsx        # HiDPI Canvas 2D tiered mesh + lazy 3D switcher
│       ├── ForceGraph3DView.tsx  # Code-split Three.js WebGL graph with pooled assets
│       ├── TelemetryFeed.tsx     # Pausable/filterable MITRE event stream
│       ├── RlBrainPanel.tsx      # Q(s, a) matrix heatmap & cumulative reward curve
│       ├── NodeInspector.tsx     # Node telemetry, neighbors & manual bite trigger
│       └── ControlBar.tsx        # Attack scenario launcher, decay control & 2D/3D toggle
└── tests/
    ├── test_swarm.py             # Unit & FastAPI REST/WebSocket integration tests
    └── verify_e2e.py             # Authenticated end-to-end WebSocket verification script
```

---

## Running Locally

### Development (`uvicorn` + `vite`)
```bash
# Install Python package + dev extras from backend/pyproject.toml and frontend deps
make install

# Start backend (:8000) and frontend (:5173) with a configured API token
export SWARMTRAP_API_TOKEN="your-local-dev-token"
export VITE_SWARMTRAP_API_TOKEN="your-local-dev-token"
make dev
```
If `VITE_SWARMTRAP_API_TOKEN` is omitted, the dashboard prompts for the token in the UI before connecting.

### Docker Compose
```bash
export SWARMTRAP_API_TOKEN="your-session-token"
docker compose up --build
```

### Tests & Production Build
```bash
# Run unit, auth, validation & WebSocket integration tests
make test

# Type-check and build production frontend bundle
make build

# Run standalone adversary scenario against the simulator
make attack SCENARIO=APT_LATERAL_MOVEMENT
```

---

## HTTP & WebSocket Interface

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Interceptor mode, active node count, bubble count |
| `GET /api/status` | Public | Full `SWARM_STATE_SYNC` topology and metrics snapshot |
| `GET /api/qtable` | Public | `32 × 5` Q-matrix, epsilon, action counts, and reward history |
| `POST /api/attack` | Token | Launch `NMAP_SYN_STORM`, `CVE_EXPLOIT_CHAIN`, `APT_LATERAL_MOVEMENT`, or `MANUAL_BITE` |
| `POST /api/reset` | Token | Cancel active attack tasks and reset mesh state |
| `WS /ws/swarm` | Token | Authenticated `SWARM_STATE_SYNC` stream, instant `SWARM_EVENT` feed & validated command channel |

---

## Simulator Scope

SwarmTrap is an **interactive MTD honeynet simulator** for adversary emulation, visualization, and reinforcement-learning policy experimentation. All packet interception runs in-memory through `UserspacePacketInterceptor` driven by `RedTeamBot`, and no live network sockets or verified kernel XDP redirection hooks are attached.
