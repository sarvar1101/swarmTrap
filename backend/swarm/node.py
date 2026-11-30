"""MicroNode state machine, protocol emulators, and dynamic persona morphing."""

import asyncio
import logging
import random
import time
from typing import Dict, List, Optional, Any
from backend.swarm.decoys import (
    DecoyEngine,
    FAKE_PASSWD_BAIT,
    FAKE_AWS_CREDS_BAIT,
    FAKE_SSH_KEY_BAIT,
    FAKE_SQLI_CRED_DUMP,
)

logger = logging.getLogger("swarmtrap.node")

DEFAULT_PROFILES = {
    "DMZ": [
        "Apache/2.4.49 (Unix) - CVE-2021-41773",
        "Nginx 1.18.0 (Ubuntu Reverse Proxy)",
        "OpenSSH 7.2p2 (Vulnerable User Auth)",
        "Tomcat/9.0.50 (Spring Actuator Exposed)",
    ],
    "APP_TIER": [
        "Redis 5.0.7 (Unauthenticated RCE)",
        "Node.js Express 4.17.1 (Prototype Pollution)",
        "Python FastAPI / Gunicorn 20.1",
        "OpenSSH 8.2p1 (Internal Mesh Auth)",
    ],
    "CROWN_JEWEL": [
        "PostgreSQL 13.1 (Core Vault DB)",
        "Vault 1.8.2 (Encrypted Secrets Store)",
        "MySQL 8.0.26 (Master Ledger)",
        "Kubernetes API Server v1.22",
    ],
}


class MicroNode:
    """Represents an autonomous micro-node in the honey-mesh."""

    def __init__(
        self,
        node_id: str,
        ip: str,
        cluster: str = "DMZ",
        open_ports: Optional[List[int]] = None,
        service_profile: Optional[str] = None,
        is_decoy: bool = False,
    ):
        self.id = node_id
        self.ip = ip
        self.cluster = cluster
        self.open_ports = open_ports or [80, 443]
        self.service_profile = service_profile or random.choice(DEFAULT_PROFILES.get(cluster, DEFAULT_PROFILES["DMZ"]))
        self.is_decoy = is_decoy
        self.status = "BUBBLE_DECOY" if is_decoy else "NORMAL"
        self.pheromone_level: float = 0.0
        self.in_bubble: bool = is_decoy
        self.tarpit_delay: float = 0.0
        self.planted_tokens: List[str] = []
        self.recent_payloads: List[Dict[str, Any]] = []
        self.last_attack_time: float = 0.0
        self.attack_count: int = 0
        self.created_at: float = time.time()

    def receive_bite(self, payload: str, src_ip: str, port: int, spike: float = 1.0) -> None:
        """Triggered when node receives attack packet or exploit probe."""
        self.pheromone_level = min(1.0, max(self.pheromone_level, spike))
        self.last_attack_time = time.time()
        self.attack_count += 1

        if not self.in_bubble:
            if "sh" in payload or "union" in payload.lower() or "passwd" in payload or "exec" in payload.lower():
                self.status = "COMPROMISED"
            else:
                self.status = "PROBED"

        self.recent_payloads.append({
            "timestamp": time.time(),
            "src_ip": src_ip,
            "port": port,
            "snippet": payload[:120],
        })
        if len(self.recent_payloads) > 20:
            self.recent_payloads.pop(0)

    def decay_pheromone(self, decay_rate: float = 0.05) -> None:
        """Decays pheromone signal by decay_rate."""
        if self.pheromone_level > 0.0:
            self.pheromone_level = max(0.0, round(self.pheromone_level - decay_rate, 4))

        # If pheromone hits 0 and node was probed, recover back to NORMAL
        if self.pheromone_level <= 0.01 and not self.in_bubble:
            if self.status in ["PROBED", "MUTATING"]:
                self.status = "NORMAL"

    def rotate_ip(self, new_ip: str) -> None:
        """Rotate virtual IP (Moving Target Defense)."""
        logger.info(f"Node {self.id} rotating IP from {self.ip} to {new_ip}")
        self.ip = new_ip
        if not self.in_bubble and self.status != "COMPROMISED":
            self.status = "MUTATING"

    def mutate_service(self, new_profile: Optional[str] = None, new_ports: Optional[List[int]] = None) -> None:
        """Morph service personality or banner."""
        if new_profile:
            self.service_profile = new_profile
        if new_ports:
            self.open_ports = new_ports
        if not self.in_bubble and self.status != "COMPROMISED":
            self.status = "MUTATING"

    def inject_tarpit(self, delay_seconds: float) -> None:
        """Set artificial network delay for tarpit deception."""
        self.tarpit_delay = delay_seconds

    def plant_honey_token(self, token_type: str = "AWS_KEY") -> str:
        """Plant synthetic credential honey-token."""
        token_id = f"HT-{self.id}-{token_type}-{random.randint(1000, 9999)}"
        self.planted_tokens.append(token_id)
        return token_id

    async def handle_request(self, port: int, raw_data: bytes, src_ip: str) -> bytes:
        """Emulate protocol response with synthetic vulnerabilities."""
        if self.tarpit_delay > 0:
            await asyncio.sleep(self.tarpit_delay)

        data_str = raw_data.decode("utf-8", errors="ignore")

        # HTTP / HTTPS (Ports 80, 443, 8080)
        if port in [80, 443, 8080]:
            lines = data_str.split("\r\n")
            first_line = lines[0] if lines else ""
            parts = first_line.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            status_code, resp_headers, body = DecoyEngine.get_http_response(path, headers, data_str)
            resp = f"HTTP/1.1 {status_code} OK\r\n"
            for hk, hv in resp_headers.items():
                resp += f"{hk}: {hv}\r\n"
            resp += f"Content-Length: {len(body)}\r\n\r\n{body}"
            return resp.encode("utf-8")

        # SSH (Port 22)
        elif port == 22:
            if "SSH" in data_str:
                return DecoyEngine.get_ssh_banner().encode("utf-8")
            return DecoyEngine.get_ssh_honey_prompt().encode("utf-8")

        # Redis (Port 6379)
        elif port == 6379:
            return DecoyEngine.get_redis_response(data_str).encode("utf-8")

        # PostgreSQL (Port 5432)
        elif port == 5432:
            return DecoyEngine.get_postgres_banner()

        # Generic default banner
        return f"OK {self.service_profile}\r\n".encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        """Serialize node telemetry for SWARM_STATE_SYNC frames."""
        return {
            "id": self.id,
            "ip": self.ip,
            "cluster": self.cluster,
            "status": self.status,
            "service": self.service_profile,
            "ports": self.open_ports,
            "pheromone": round(self.pheromone_level, 3),
            "in_bubble": self.in_bubble,
        }
