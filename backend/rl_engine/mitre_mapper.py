"""Maps network payloads, probes, and commands to MITRE ATT&CK TTP IDs."""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional


@dataclass
class MitreTTP:
    id: str
    name: str
    tactic: str
    stage: int  # 0: Recon, 1: Initial Access / Brute Force, 2: RCE / Exploit, 3: Lateral Movement
    payload_snippet: str
    confidence: float

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "tactic": self.tactic,
            "stage": self.stage,
            "payload_snippet": self.payload_snippet,
            "confidence": self.confidence,
        }


# Signature patterns for MITRE ATT&CK classification in order of evaluation priority
TTP_SIGNATURES = [
    # 1. Exploit Public-Facing Application (RCE / Web CVE path traversal)
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "stage": 2,
        "patterns": [
            r"/cgi-bin/\.%2e",
            r"/icons/\.%2e",
            r"/\.%2e/%2e%2e",
            r"\$\{jndi:",
            r"spring-boot",
            r"actuator/env",
        ],
        "ports": [80, 443, 8080],
    },
    # 2. Lateral Movement
    {
        "id": "T1021.004",
        "name": "SSH Pivoting to Internal Nodes",
        "tactic": "Lateral Movement",
        "stage": 3,
        "patterns": [
            r"ssh\s+.*10\.200\.",
            r"ssh-rsa",
            r"OPENSSH PRIVATE KEY",
            r"pivot",
            r"FLAG\{",
            r"AKIAIOSFODNN7",
        ],
        "ports": [22, 6379, 5432],
    },
    # 3. Persistence via Scheduled Tasks
    {
        "id": "T1053.003",
        "name": "Cron Job Injection via Redis",
        "tactic": "Persistence",
        "stage": 2,
        "patterns": [
            r"config\s+set\s+dir\s+/var/spool/cron",
            r"config\s+set\s+dbfilename\s+root",
        ],
        "ports": [6379],
    },
    # 4. Credential Harvesting
    {
        "id": "T1552.001",
        "name": "Credentials In Files (/etc/passwd, AWS)",
        "tactic": "Credential Access",
        "stage": 2,
        "patterns": [
            r"etc/passwd",
            r"etc/shadow",
            r"\.aws/credentials",
            r"id_rsa",
            r"UNION\s+SELECT",
            r"information_schema",
        ],
        "ports": [80, 443, 5432],
    },
    # 5. Injection / Shell Execution
    {
        "id": "T1059.004",
        "name": "Unix Shell & Command Injection",
        "tactic": "Execution",
        "stage": 2,
        "patterns": [
            r"/bin/sh",
            r"/bin/bash",
            r"curl\s+http",
            r"wget\s+http",
            r"whoami",
            r"id; uname -a",
        ],
        "ports": [80, 443, 22, 6379],
    },
    # 6. Initial Access & Brute Force
    {
        "id": "T1110.001",
        "name": "Password Guessing / Brute Force",
        "tactic": "Credential Access",
        "stage": 1,
        "patterns": [r"password", r"admin:admin", r"root:root", r"guest", r"hydra", r"AUTH"],
        "ports": [22, 6379, 5432],
    },
    # 7. Reconnaissance / Active Scanning
    {
        "id": "T1595.001",
        "name": "Port Scanning / SYN Sweep",
        "tactic": "Reconnaissance",
        "stage": 0,
        "patterns": [r"SYN", r"NMAP", r"ZMap", r"masscan"],
        "ports": [22, 80, 443, 6379, 5432, 8080],
    },
    {
        "id": "T1595.002",
        "name": "Vulnerability Scanning",
        "tactic": "Reconnaissance",
        "stage": 0,
        "patterns": [r"nikto", r"nuclei", r"gobuster", r"dirbuster", r"sqlmap", r"wpscan"],
        "ports": [80, 443, 8080],
    },
]


class MitreMapper:
    """Classifies attack traffic into MITRE ATT&CK TTPs."""

    @staticmethod
    def classify_payload(payload: str, port: int, tcp_flags: int = 0x02) -> MitreTTP:
        snippet = payload[:90].replace("\r", " ").replace("\n", " ").strip()
        if not snippet:
            snippet = f"TCP Flags 0x{tcp_flags:02X} on Port {port}"

        # Match signatures in prioritized order
        for sig in TTP_SIGNATURES:
            for pattern in sig["patterns"]:
                if re.search(pattern, payload, re.IGNORECASE):
                    return MitreTTP(
                        id=sig["id"],
                        name=sig["name"],
                        tactic=sig["tactic"],
                        stage=sig["stage"],
                        payload_snippet=snippet,
                        confidence=0.95,
                    )

        # Fallback based on port and packet flags
        if tcp_flags == 0x02:  # Pure SYN without ACK
            return MitreTTP(
                id="T1595.001",
                name="TCP SYN Reconnaissance Scan",
                tactic="Reconnaissance",
                stage=0,
                payload_snippet=f"SYN Packet to Port {port}",
                confidence=0.85,
            )

        if port == 22:
            return MitreTTP(
                id="T1110.001",
                name="SSH Authentication Probe",
                tactic="Credential Access",
                stage=1,
                payload_snippet=snippet,
                confidence=0.80,
            )
        elif port in [80, 443, 8080]:
            return MitreTTP(
                id="T1190",
                name="Web Application Probe",
                tactic="Initial Access",
                stage=1,
                payload_snippet=snippet,
                confidence=0.75,
            )
        elif port == 6379:
            return MitreTTP(
                id="T1110",
                name="Redis In-Memory Probe",
                tactic="Initial Access",
                stage=1,
                payload_snippet=snippet,
                confidence=0.75,
            )

        return MitreTTP(
            id="T1595",
            name="General Network Reconnaissance",
            tactic="Reconnaissance",
            stage=0,
            payload_snippet=snippet,
            confidence=0.60,
        )
