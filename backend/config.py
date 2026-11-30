"""SwarmTrap configuration and immutable default constants."""
from typing import List
from pydantic import BaseModel, ConfigDict


class SwarmConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    # Network topology
    TOTAL_NODES: int = 36
    SUBNET_PREFIX: str = "10.200.1."
    CLUSTER_DMZ_COUNT: int = 12       # node-01 to node-12
    CLUSTER_APP_COUNT: int = 14       # node-13 to node-26
    CLUSTER_JEWEL_COUNT: int = 10     # node-27 to node-36

    # Ports
    PORT_SSH: int = 22
    PORT_HTTP: int = 80
    PORT_HTTPS: int = 443
    PORT_REDIS: int = 6379
    PORT_POSTGRES: int = 5432
    ALL_PORTS: List[int] = [22, 80, 443, 6379, 5432]

    # Small-World Graph parameters (Watts-Strogatz)
    WS_K_NEIGHBORS: int = 4
    WS_BETA_REWIRE: float = 0.2

    # Pheromone parameters
    PHEROMONE_SPIKE: float = 1.0
    PHEROMONE_CASCADE: float = 0.6
    DEFAULT_PHEROMONE_DECAY_RATE: float = 0.05
    PHEROMONE_TICK_SEC: float = 1.0

    # Bubble quarantine
    BUBBLE_DECOY_MIN: int = 4
    BUBBLE_DECOY_MAX: int = 6
    MAX_ACTIVE_DECOYS: int = 15

    # RL Hyperparameters
    RL_ALPHA: float = 0.1          # Learning rate
    RL_GAMMA: float = 0.9          # Discount factor
    RL_EPSILON_START: float = 0.25 # Exploration rate
    RL_EPSILON_MIN: float = 0.05
    RL_EPSILON_DECAY: float = 0.99

    # RL Rewards
    REWARD_NEW_TTP: float = 15.0
    REWARD_BUBBLE_DWELL_PER_SEC: float = 5.0
    REWARD_CROWN_JEWEL_HIT: float = -20.0
    REWARD_DISCONNECT_PENALTY: float = -10.0

    # WebSocket Broadcast Rate
    BROADCAST_IDLE_HZ: float = 1.0
    BROADCAST_ACTIVE_HZ: float = 2.0
    ACTIVE_WINDOW_SEC: float = 5.0


CONFIG = SwarmConfig()
