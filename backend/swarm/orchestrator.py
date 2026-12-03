"""Swarm Orchestrator: topology management, pheromone cascade, and deception bubble isolation."""

import asyncio
import logging
import math
import random
import time
import uuid
from typing import Dict, List, Set, Tuple, Optional, Any
from backend.config import CONFIG
from backend.swarm.node import MicroNode, DEFAULT_PROFILES
from backend.ebpf.loader import UserspacePacketInterceptor, get_packet_interceptor
from backend.rl_engine.agent import RlMtdAgent, generate_state_name, ACTIONS, ACTION_DESCRIPTIONS
from backend.rl_engine.mitre_mapper import MitreMapper, MitreTTP

logger = logging.getLogger("swarmtrap.orchestrator")


class SwarmOrchestrator:
    """Orchestrates 36-node micro-honeynet mesh, RL MTD defense, and dynamic deception bubbles."""

    def __init__(
        self,
        interceptor: Optional[UserspacePacketInterceptor] = None,
        pheromone_decay_rate: float = CONFIG.DEFAULT_PHEROMONE_DECAY_RATE,
    ):
        self.interceptor = interceptor or get_packet_interceptor()
        self.rl_agent = RlMtdAgent()
        self.nodes: Dict[str, MicroNode] = {}
        self.adjacency: Dict[str, Set[str]] = {}
        self.bubble_count: int = 0
        self.mutations_executed: int = 0
        self.captured_ttps: Set[str] = set()
        self.recent_events: List[Dict[str, Any]] = []
        self.event_subscribers: List[asyncio.Queue] = []
        self.attacker_start_time: Optional[float] = None
        self.last_attacker_activity: float = 0.0
        self.dwell_time_accumulator: float = 0.0
        self._decoy_seq: int = 0
        self.pheromone_decay_rate: float = CONFIG.DEFAULT_PHEROMONE_DECAY_RATE
        self.set_pheromone_decay_rate(pheromone_decay_rate)

        # Background tasks
        self._decay_task: Optional[asyncio.Task] = None
        self._running: bool = False

        # Initialize network topology
        self._init_topology()

    def _init_topology(self):
        """Build Watts-Strogatz small-world graph across 3 tiers (36 nodes)."""
        self.nodes.clear()
        self.adjacency.clear()

        # 1. Instantiate 36 MicroNodes across DMZ, APP_TIER, and CROWN_JEWEL
        for i in range(1, CONFIG.TOTAL_NODES + 1):
            node_id = f"node-{i:02d}"
            ip = f"{CONFIG.SUBNET_PREFIX}{i}"

            if i <= CONFIG.CLUSTER_DMZ_COUNT:
                cluster = "DMZ"
                ports = [80, 443, 22]
            elif i <= (CONFIG.CLUSTER_DMZ_COUNT + CONFIG.CLUSTER_APP_COUNT):
                cluster = "APP_TIER"
                ports = [6379, 80, 22]
            else:
                cluster = "CROWN_JEWEL"
                ports = [5432, 22]

            node = MicroNode(node_id=node_id, ip=ip, cluster=cluster, open_ports=ports)
            self.nodes[node_id] = node
            self.adjacency[node_id] = set()

        # 2. Watts-Strogatz ring lattice with k=4 nearest neighbors
        node_ids = list(self.nodes.keys())
        n = len(node_ids)
        k = CONFIG.WS_K_NEIGHBORS
        beta = CONFIG.WS_BETA_REWIRE

        for i in range(n):
            u = node_ids[i]
            for j in range(1, k // 2 + 1):
                v_idx = (i + j) % n
                v = node_ids[v_idx]
                self.adjacency[u].add(v)
                self.adjacency[v].add(u)

        # 3. Random rewiring with probability beta
        for i in range(n):
            u = node_ids[i]
            for j in range(1, k // 2 + 1):
                if random.random() < beta:
                    v_idx = (i + j) % n
                    old_v = node_ids[v_idx]
                    # Select alternative target
                    candidates = [node for node in node_ids if node != u and node not in self.adjacency[u]]
                    if candidates:
                        new_v = random.choice(candidates)
                        if old_v in self.adjacency[u]:
                            self.adjacency[u].remove(old_v)
                        if u in self.adjacency[old_v]:
                            self.adjacency[old_v].remove(u)
                        self.adjacency[u].add(new_v)
                        self.adjacency[new_v].add(u)

        logger.info(f"Initialized Swarm topology with {len(self.nodes)} nodes across 3 tiers.")

    def get_links(self) -> List[Dict[str, Any]]:
        """Compute unique links for frontend graph rendering."""
        links = []
        seen = set()

        for u, neighbors in self.adjacency.items():
            for v in neighbors:
                link_key = tuple(sorted([u, v]))
                if link_key not in seen:
                    seen.add(link_key)
                    u_node = self.nodes.get(u)
                    v_node = self.nodes.get(v)

                    # Determine link visual type and traffic intensity
                    is_bubble = bool((u_node and u_node.in_bubble) or (v_node and v_node.in_bubble))
                    max_pheromone = max(
                        u_node.pheromone_level if u_node else 0.0,
                        v_node.pheromone_level if v_node else 0.0,
                    )
                    intensity = 0.9 if is_bubble else max(0.1, max_pheromone)

                    links.append({
                        "source": u,
                        "target": v,
                        "type": "BUBBLE_LINK" if is_bubble else "NORMAL_LINK",
                        "traffic_intensity": round(intensity, 2),
                    })
        return links

    def start_background_tasks(self):
        """Start async pheromone decay timer loop."""
        if self._decay_task is None or self._decay_task.done():
            self._running = True
            self._decay_task = asyncio.create_task(self._decay_loop())

    async def stop_background_tasks(self):
        """Stop background tasks."""
        self._running = False
        if self._decay_task:
            self._decay_task.cancel()
            try:
                await self._decay_task
            except asyncio.CancelledError:
                pass

    async def _decay_loop(self):
        """Continuous pheromone decay loop."""
        while self._running:
            try:
                await asyncio.sleep(CONFIG.PHEROMONE_TICK_SEC)
                self.decay_pheromones()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in pheromone decay loop: {e}")

    def set_pheromone_decay_rate(self, rate: float) -> float:
        """Validate and update per-orchestrator pheromone decay rate."""
        if not math.isfinite(rate) or not (0.01 <= rate <= 1.0):
            raise ValueError("decay_rate must be between 0.01 and 1.0")
        self.pheromone_decay_rate = float(rate)
        return self.pheromone_decay_rate

    def decay_pheromones(self, decay_rate: Optional[float] = None):
        """Decay pheromones across all nodes."""
        effective_rate = self.pheromone_decay_rate if decay_rate is None else decay_rate
        for node in self.nodes.values():
            node.decay_pheromone(effective_rate)

    def subscribe_events(self) -> asyncio.Queue:
        """Subscribe to live SWARM_EVENT stream."""
        q = asyncio.Queue(maxsize=100)
        self.event_subscribers.append(q)
        return q

    def unsubscribe_events(self, q: asyncio.Queue):
        if q in self.event_subscribers:
            self.event_subscribers.remove(q)

    def _broadcast_event(self, event_dict: Dict[str, Any]):
        self.recent_events.append(event_dict)
        if len(self.recent_events) > 50:
            self.recent_events.pop(0)

        for q in list(self.event_subscribers):
            try:
                q.put_nowait(event_dict)
            except asyncio.QueueFull:
                pass

    def _allocate_unique_ip(self, prefix: str, start_octet: int, end_octet: int) -> Optional[str]:
        """Allocate an unused IPv4 address in the given last-octet range."""
        used_ips = {node.ip for node in self.nodes.values()}
        candidates = [
            f"{prefix}{octet}"
            for octet in range(start_octet, end_octet + 1)
            if f"{prefix}{octet}" not in used_ips
        ]
        if not candidates:
            return None
        return random.choice(candidates)

    def _allocate_decoy_ip(self) -> str:
        """Allocate a unique IP for a synthetic decoy node."""
        ip = self._allocate_unique_ip("10.200.99.", 1, 254)
        if ip is not None:
            return ip
        fallback = self._allocate_unique_ip("10.200.98.", 1, 254)
        if fallback is not None:
            return fallback
        return f"10.200.97.{(self._decoy_seq % 250) + 1}"

    def _commit_idle_dwell(self, now: float) -> float:
        """Commit completed session dwell time once the 30s idle window elapses."""
        if self.attacker_start_time is None:
            return self.dwell_time_accumulator

        if (now - self.last_attacker_activity) < 30.0:
            return self.dwell_time_accumulator + max(0.0, now - self.attacker_start_time)

        session_elapsed = max(0.0, self.last_attacker_activity - self.attacker_start_time)
        self.dwell_time_accumulator += session_elapsed
        self.attacker_start_time = None
        return self.dwell_time_accumulator

    def get_state_sync(self) -> Dict[str, Any]:
        """Generate SWARM_STATE_SYNC telemetry snapshot."""
        now = time.time()
        dwell = self._commit_idle_dwell(now)

        return {
            "type": "SWARM_STATE_SYNC",
            "timestamp": round(now, 3),
            "pheromone_decay_rate": round(self.pheromone_decay_rate, 3),
            "metrics": {
                "active_nodes": len(self.nodes),
                "isolated_bubbles": self.bubble_count,
                "mutations_executed": self.mutations_executed,
                "attacker_dwell_time_sec": round(dwell, 1),
                "captured_ttps_count": len(self.captured_ttps),
            },
            "nodes": [node.to_dict() for node in self.nodes.values()],
            "links": self.get_links(),
        }

    def process_bite(
        self,
        src_ip: str,
        target_node_id: str,
        port: int,
        payload: str,
        tcp_flags: int = 0x02,
        protocol: str = "TCP",
    ) -> Dict[str, Any]:
        """Handles an incoming attack probe, triggers pheromone cascade & RL mutation."""
        now = time.time()
        self._commit_idle_dwell(now)
        if self.attacker_start_time is None:
            self.attacker_start_time = now
        self.last_attacker_activity = now

        target_node = self.nodes.get(target_node_id)
        if not target_node:
            # Fallback to first DMZ node if id invalid
            target_node = next(iter(self.nodes.values()))
            target_node_id = target_node.id

        # 1. Packet Interception & Logging
        pkt_event = self.interceptor.process_packet(
            src_ip=src_ip,
            dst_ip=target_node.ip,
            src_port=random.randint(40000, 60000),
            dst_port=port,
            tcp_flags=tcp_flags,
            payload=payload,
            protocol=protocol,
        )

        # 2. MITRE TTP Classification
        ttp: MitreTTP = MitreMapper.classify_payload(payload, port, tcp_flags)
        is_new_ttp = ttp.id not in self.captured_ttps
        self.captured_ttps.add(ttp.id)

        # 3. Pheromone Cascade
        # Target node spikes to 1.0
        target_node.receive_bite(payload=payload, src_ip=src_ip, port=port, spike=CONFIG.PHEROMONE_SPIKE)

        # Immediate 1-hop neighbors receive +0.6 cascade
        neighbors = list(self.adjacency.get(target_node_id, set()))
        for n_id in neighbors:
            if n_id in self.nodes:
                neighbor = self.nodes[n_id]
                neighbor.pheromone_level = min(1.0, round(neighbor.pheromone_level + CONFIG.PHEROMONE_CASCADE, 3))
                if neighbor.status == "NORMAL":
                    neighbor.status = "PROBED"

        # 4. Formulate RL State
        service_type = "WEB"
        if port == 22:
            service_type = "SSH"
        elif port == 6379:
            service_type = "CACHE"
        elif port == 5432:
            service_type = "DB"

        aggression = "HIGH" if (target_node.attack_count >= 3 or tcp_flags == 0x02) else "LOW"
        state_name = generate_state_name(ttp.stage, service_type, aggression)

        # 5. RL Decision within 50ms
        action_idx, action_name, q_val = self.rl_agent.select_action(state_name)

        # 6. Execute Moving Target Defense Mutation
        mutation_summary = self._execute_mutation(
            action_name=action_name,
            target_node=target_node,
            neighbors=neighbors,
            ttp=ttp,
            src_ip=src_ip,
            port=port,
        )
        self.mutations_executed += 1

        # 7. Calculate Reward
        reward = 0.0
        if is_new_ttp:
            reward += CONFIG.REWARD_NEW_TTP

        if target_node.in_bubble:
            reward += CONFIG.REWARD_BUBBLE_DWELL_PER_SEC

        if target_node.cluster == "CROWN_JEWEL" and not target_node.in_bubble:
            reward += CONFIG.REWARD_CROWN_JEWEL_HIT

        # Next state approximation
        next_stage = min(3, ttp.stage + (1 if not target_node.in_bubble else 0))
        next_state_name = generate_state_name(next_stage, service_type, aggression)

        # 8. Q-Table Update
        updated_q = self.rl_agent.update(state_name, action_idx, reward, next_state_name)

        # 9. Format SWARM_EVENT frame
        severity = "CRITICAL" if ttp.stage >= 2 else ("WARNING" if ttp.stage == 1 else "INFO")
        event_dict = {
            "type": "SWARM_EVENT",
            "event_id": f"evt-{uuid.uuid4().hex[:6]}",
            "timestamp": round(now, 3),
            "severity": severity,
            "category": "BITE_DETECTED",
            "source_ip": src_ip,
            "target_node": target_node.id,
            "mitre_ttp": {
                "id": ttp.id,
                "name": ttp.name,
                "payload_snippet": ttp.payload_snippet,
            },
            "rl_decision": {
                "state": state_name,
                "action": action_name,
                "q_value": round(updated_q, 2),
                "reward_delta": round(reward, 1),
                "mutation_summary": mutation_summary,
            },
        }

        self._broadcast_event(event_dict)
        return event_dict

    def _execute_mutation(
        self,
        action_name: str,
        target_node: MicroNode,
        neighbors: List[str],
        ttp: MitreTTP,
        src_ip: str,
        port: int,
    ) -> str:
        """Executes the defense policy chosen by the RL agent."""
        if action_name == "SHUFFLE_TOPOLOGY":
            # A0: Rotate IPs and open ports across 1-hop uncompromised neighbors
            rotated_count = 0
            for n_id in neighbors:
                n_node = self.nodes.get(n_id)
                if n_node and not n_node.in_bubble and n_node.status != "COMPROMISED":
                    old_ip = n_node.ip
                    new_ip = self._allocate_unique_ip(CONFIG.SUBNET_PREFIX, 37, 220)
                    if new_ip is None:
                        continue
                    n_node.rotate_ip(new_ip)
                    # Update any prior NAT mappings targeting old_ip, and register old_ip -> new_ip
                    for (orig_ip, orig_port), (mapped_ip, mapped_port) in list(
                        self.interceptor.mutation_map.items()
                    ):
                        if mapped_ip == old_ip:
                            self.interceptor.set_mutation(orig_ip, orig_port, new_ip, mapped_port)
                    for p in n_node.open_ports:
                        self.interceptor.set_mutation(old_ip, p, new_ip, p)
                    rotated_count += 1
            return f"Rotated IPs/ports across {rotated_count} uncompromised neighbor nodes (nmap recon invalidated)"

        elif action_name == "MORPH_SERVICE_BANNER":
            # A1: Morph service banner to advertise CVE bait
            bait_options = [
                "Apache/2.4.49 (Unix) - CVE-2021-41773 Bait",
                "OpenSSH 7.2p2 (Ubuntu-4ubuntu2.8) - UserAuth Bait",
                "Redis 5.0.7 (Unauthenticated Cron Bait)",
                "Tomcat/9.0.50 (Spring Actuator Exposed Bait)",
            ]
            new_banner = random.choice(bait_options)
            target_node.mutate_service(new_profile=new_banner)
            return f"Morphed {target_node.id} banner to '{new_banner}'"

        elif action_name == "ISOLATE_IN_BUBBLE":
            # A2: Quarantine compromised node and spawn 4-6 synthetic BUBBLE_DECOYs
            return self._isolate_node_in_bubble(target_node)

        elif action_name == "INJECT_TARPIT_DELAY":
            # A3: Inject 800ms latency to stall scanner
            target_node.inject_tarpit(0.8)
            for n_id in neighbors:
                if n_id in self.nodes:
                    self.nodes[n_id].inject_tarpit(0.5)
            return f"Injected 800ms tarpit delay on {target_node.id} and neighbor nodes to stall automated scanning"

        elif action_name == "PLANT_HONEY_TOKEN":
            # A4: Plant high-value AWS / SSH honey token pointing to an internal decoy
            token_id = target_node.plant_honey_token("AWS_SECRETS")
            existing_decoys = [n for n in self.nodes.values() if n.is_decoy]
            if existing_decoys:
                trap_node = random.choice(existing_decoys)
                self.adjacency[trap_node.id].add(target_node.id)
                self.adjacency[target_node.id].add(trap_node.id)
                return f"Planted honey-token {token_id} on {target_node.id} pointing to active decoy trap {trap_node.id}"
            else:
                self._decoy_seq += 1
                decoy_id = f"decoy-trap-{self._decoy_seq:03d}"
                decoy_ip = self._allocate_decoy_ip()
                trap_node = MicroNode(
                    node_id=decoy_id,
                    ip=decoy_ip,
                    cluster="DMZ",
                    service_profile="Vault 1.8.2 (Honey-Token Trap Listener)",
                    is_decoy=True,
                )
                self.nodes[decoy_id] = trap_node
                self.adjacency[decoy_id] = {target_node.id}
                self.adjacency[target_node.id].add(decoy_id)
                return f"Planted honey-token {token_id} on {target_node.id} pointing to synthetic trap {decoy_id}"

        return "Maintained baseline swarm posture"

    def _prune_oldest_decoys(self, count_to_remove: int):
        """Prunes oldest BUBBLE_DECOY nodes when exceeding capacity."""
        if count_to_remove <= 0:
            return
        decoy_nodes = [n for n in self.nodes.values() if n.is_decoy]
        decoy_nodes.sort(key=lambda n: n.created_at)
        to_prune = decoy_nodes[:count_to_remove]
        for d in to_prune:
            d_id = d.id
            d_ip = d.ip
            self.nodes.pop(d_id, None)
            neighbors = list(self.adjacency.pop(d_id, set()))
            for n_id in neighbors:
                if n_id in self.adjacency:
                    self.adjacency[n_id].discard(d_id)
            keys_to_remove = [
                k for k, v in self.interceptor.mutation_map.items() if v[0] == d_ip
            ]
            for k in keys_to_remove:
                self.interceptor.remove_mutation(k[0], k[1])
        logger.info(f"Pruned {len(to_prune)} oldest decoy nodes to respect {CONFIG.MAX_ACTIVE_DECOYS} decoy cap.")

    def _isolate_node_in_bubble(self, target_node: MicroNode) -> str:
        """Detaches target from real nodes and surrounds it with synthetic BUBBLE_DECOYs."""
        # Prevent duplicate bubble spawning if already quarantined
        if target_node.in_bubble:
            active_decoys_count = len([n for n in self.nodes.values() if n.is_decoy])
            return f"Target {target_node.id} is already quarantined in active deception bubble ({active_decoys_count} decoys engaged)"

        target_node.in_bubble = True
        target_node.status = "COMPROMISED"
        self.bubble_count = len([n for n in self.nodes.values() if not n.is_decoy and n.in_bubble])

        # 1. Sever links to healthy production nodes
        old_neighbors = list(self.adjacency.get(target_node.id, set()))
        for n_id in old_neighbors:
            n_node = self.nodes.get(n_id)
            if n_node and not n_node.in_bubble:
                self.adjacency[target_node.id].discard(n_id)
                self.adjacency[n_id].discard(target_node.id)

        # 2. Cap total active decoys at MAX_ACTIVE_DECOYS
        num_decoys = random.randint(CONFIG.BUBBLE_DECOY_MIN, CONFIG.BUBBLE_DECOY_MAX)
        current_decoys = [n for n in self.nodes.values() if n.is_decoy]
        overflow = (len(current_decoys) + num_decoys) - CONFIG.MAX_ACTIVE_DECOYS
        if overflow > 0:
            self._prune_oldest_decoys(overflow)

        new_decoy_ids = []

        decoy_archetypes = [
            ("Adminer 4.8.1 (DB Web GUI)", [80, 8080], "DMZ"),
            ("MySQL 8.0.26 (Master Ledger Decoy)", [3306, 5432], "CROWN_JEWEL"),
            ("Redis 5.0.7 (Unauth Pivot Cache)", [6379], "APP_TIER"),
            ("OpenSSH 7.2p2 (Lateral Jump Box)", [22], "DMZ"),
            ("Vault 1.8.2 (Encrypted Keys Trap)", [8200], "CROWN_JEWEL"),
            ("Elasticsearch 7.10 (Data Dump Decoy)", [9200], "APP_TIER"),
        ]

        for i in range(num_decoys):
            self._decoy_seq += 1
            d_id = f"decoy-{self.bubble_count:02d}-{self._decoy_seq}"
            d_ip = self._allocate_decoy_ip()
            arch = decoy_archetypes[i % len(decoy_archetypes)]

            decoy_node = MicroNode(
                node_id=d_id,
                ip=d_ip,
                cluster=arch[2],
                open_ports=arch[1],
                service_profile=arch[0],
                is_decoy=True,
            )
            decoy_node.pheromone_level = 0.85
            self.nodes[d_id] = decoy_node
            self.adjacency[d_id] = set()
            new_decoy_ids.append(d_id)

            # Link target_node to decoy
            self.adjacency[target_node.id].add(d_id)
            self.adjacency[d_id].add(target_node.id)

            # Redirect target_node virtual IP:port in eBPF mutation map to this decoy
            for p in arch[1]:
                self.interceptor.set_mutation(target_node.ip, p, d_ip, p)

        # 3. Interconnect decoys inside the bubble to form synthetic internal mesh
        for i in range(len(new_decoy_ids) - 1):
            u_d = new_decoy_ids[i]
            v_d = new_decoy_ids[i + 1]
            self.adjacency[u_d].add(v_d)
            self.adjacency[v_d].add(u_d)

        summary = (
            f"Quarantined {target_node.id}: severed {len(old_neighbors)} production edges; "
            f"spawned {num_decoys} synthetic BUBBLE_DECOY nodes ({', '.join(new_decoy_ids)})"
        )
        logger.info(summary)
        return summary

    def reset_swarm(self):
        """Resets swarm to original clean state."""
        self.interceptor.clear_mutations()
        self.bubble_count = 0
        self.mutations_executed = 0
        self.captured_ttps.clear()
        self.attacker_start_time = None
        self.last_attacker_activity = 0.0
        self.dwell_time_accumulator = 0.0
        self._decoy_seq = 0
        self.recent_events.clear()
        for q in list(self.event_subscribers):
            while not q.empty():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    break
        self._init_topology()
        logger.info("Swarm reset to clean initial state.")
