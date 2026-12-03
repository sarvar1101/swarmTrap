"""Synthetic CVE response templates and deception bait generators."""

import base64
import json
import time
from typing import Any, Dict, Optional, Tuple

FAKE_PASSWD_BAIT = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
sync:x:4:65534:sync:/bin:/bin/sync
games:x:5:60:games:/usr/games:/usr/sbin/nologin
man:x:6:12:man:/var/cache/man:/usr/sbin/nologin
lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin
mail:x:8:8:mail:/var/mail:/usr/sbin/nologin
news:x:9:9:news:/var/spool/news:/usr/sbin/nologin
uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin
proxy:x:13:13:proxy:/bin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
backup:x:34:34:backup:/var/backups:/usr/sbin/nologin
list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin
irc:x:39:39:ircd:/run/ircd:/usr/sbin/nologin
gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
swarm-admin:x:1000:1000:Swarm Operations Admin:/home/swarm-admin:/bin/bash
deployer:x:1001:1001:CI/CD Automated Deployer:/home/deployer:/bin/sh
postgres:x:105:111:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
redis:x:106:112:Redis In-Memory Store,,,:/var/lib/redis:/usr/sbin/nologin
"""

FAKE_SHADOW_BAIT = """root:$6$rounds=656000$salt987$k9.d8Xj39uOQe.fakeHashRoot1234567890abcdefghijklmnopqrstuvwxyz:19700:0:99999:7:::
swarm-admin:$6$rounds=656000$honeySalt$mZ9vKpQwertyFakeHashSwarmAdmin9876543210:19700:0:99999:7:::
deployer:$6$rounds=656000$ciSalt$xYz123DeployerKeyHashPlaceholder45678:19700:0:99999:7:::
"""

FAKE_AWS_CREDS_BAIT = """[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE_HONEY
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY_MTD
region = us-east-1
# HoneyToken ID: HT-9942-AWS-DEC-01
"""

FAKE_SSH_KEY_BAIT = """-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEAv8jfakePivotingKeyToDecoyDatabaseNode10.200.1.28AAAA
G3N3YXJtLWRlY295LXBpdn90LWtleS1tdGQtYmFpdAAAAAECAwQFBgcICQ==
-----END OPENSSH PRIVATE KEY-----
"""

FAKE_SQLI_CRED_DUMP = [
    {"id": 1, "username": "admin", "password_hash": "e38ad214943daad1d64c102faec29de4afe9da3d", "role": "superadmin", "token": "HT-TOKEN-DB-ADMIN"},
    {"id": 2, "username": "ciso", "password_hash": "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918", "role": "security", "token": "HT-TOKEN-SEC-OFFICER"},
    {"id": 3, "username": "api_gateway", "password_hash": "21232f297a57a5a743894a0e4a801fc3", "role": "service_account", "token": "FLAG{sw4rm_mtd_deception_success}"},
]

FAKE_SPRING_ACTUATOR_ENV = {
    "profiles": ["production", "cloud"],
    "propertySources": [
        {
            "name": "applicationConfig: [classpath:/application.yml]",
            "properties": {
                "spring.datasource.url": {"value": "jdbc:postgresql://10.200.1.28:5432/core_vault"},
                "spring.datasource.username": {"value": "vault_admin"},
                "spring.datasource.password": {"value": "****** (Honey-DB-Secret-99)"},
                "swarm.mesh.token": {"value": "SWARM-TOKEN-7b49cf81e3a4"},
                "aws.honey.key": {"value": "AKIAIOSFODNN7EXAMPLE_HONEY"}
            }
        }
    ]
}


class DecoyEngine:
    """Generates synthetic CVE vulnerability responses and honey-tokens."""

    @staticmethod
    def get_http_response(path: str, headers: Dict[str, str], body: str) -> Tuple[int, Dict[str, str], str]:
        path_lower = path.lower()
        body_lower = body.lower()

        # Apache 2.4.49 / 2.4.50 Path Traversal (CVE-2021-41773 / CVE-2021-42013)
        if "/cgi-bin/.%2e" in path_lower or "/icons/.%2e" in path_lower or "/.%2e" in path_lower or "etc/passwd" in path_lower:
            return 200, {"Content-Type": "text/plain", "Server": "Apache/2.4.49 (Unix)"}, FAKE_PASSWD_BAIT

        # SQL Injection in query params or body
        if any(keyword in path_lower or keyword in body_lower for keyword in ["union", "select", "1=1", "' or '", "--", "information_schema"]):
            content = json.dumps({"status": "success", "results": FAKE_SQLI_CRED_DUMP})
            return 200, {"Content-Type": "application/json", "Server": "Apache/2.4.49 (Unix)"}, content

        # Spring Boot Actuator exposure
        if "/actuator/env" in path_lower or "/actuator/health" in path_lower:
            return 200, {"Content-Type": "application/json", "Server": "Tomcat/9.0.50"}, json.dumps(FAKE_SPRING_ACTUATOR_ENV)

        # Log4j JNDI probe
        if "${jndi:" in path_lower or "${jndi:" in body_lower:
            return 200, {"Content-Type": "text/html", "Server": "Apache-Coyote/1.1"}, "<html><body>Logging JNDI request... Ref: ldap://10.200.1.30:1389/Exploit</body></html>"

        # AWS Honey-Token Request
        if "/.aws/credentials" in path_lower or "/latest/meta-data/" in path_lower:
            return 200, {"Content-Type": "text/plain"}, FAKE_AWS_CREDS_BAIT

        # Default web response
        return 200, {"Content-Type": "text/html", "Server": "Apache/2.4.49 (Unix)"}, "<html><head><title>Internal Portal</title></head><body><h1>Enterprise Portal Gateway</h1></body></html>"

    @staticmethod
    def get_ssh_banner() -> str:
        return "SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n"

    @staticmethod
    def get_ssh_honey_prompt() -> str:
        return "swarm-admin@prod-gw-01:~$ "

    @staticmethod
    def get_redis_response(cmd: str) -> str:
        cmd_upper = cmd.strip().upper()
        if cmd_upper.startswith("PING"):
            return "+PONG\r\n"
        elif cmd_upper.startswith("INFO"):
            info_body = (
                "# Server\r\n"
                "redis_version:5.0.7\r\n"
                "os:Linux 5.15.0-x86_64\r\n"
                "role:master\r\n"
                "connected_slaves:2\r\n"
                "slave0:ip=10.200.1.28,port=6379,state=online\r\n"
                "master_repl_offset:149202\r\n"
                "# Keyspace\r\n"
                "db0:keys=42,expires=12\r\n"
            )
            return f"${len(info_body.encode('utf-8'))}\r\n{info_body}\r\n"
        elif cmd_upper.startswith("KEYS"):
            return "*3\r\n$13\r\nsession:admin\r\n$11\r\nvault:token\r\n$13\r\nbackup:db_uri\r\n"
        elif cmd_upper.startswith("GET VAULT:TOKEN"):
            return "$32\r\ns.7981cfda82490192ea91bcad981a\r\n"
        elif cmd_upper.startswith("CONFIG"):
            return "+OK\r\n"
        return "+OK\r\n"

    @staticmethod
    def get_postgres_banner() -> bytes:
        # Standard PostgreSQL ReadyForQuery payload
        return b"R\x00\x00\x00\x08\x00\x00\x00\x00Z\x00\x00\x00\x05I"
