"""Reinforcement Learning / Game-Theoretic Moving Target Defense Decision Engine."""

import random
import numpy as np
from typing import Dict, List, Tuple, Any, Optional
from backend.config import CONFIG

# Action Definitions
ACTIONS = [
    "SHUFFLE_TOPOLOGY",      # A0: Rotate IPs and ports across 1-hop neighbors
    "MORPH_SERVICE_BANNER", # A1: Morph service banner to match vulnerability bait
    "ISOLATE_IN_BUBBLE",     # A2: Sever real links, spawn 4-6 decoys, isolate attacker
    "INJECT_TARPIT_DELAY",   # A3: Add 400-1200ms latency to stall scanner
    "PLANT_HONEY_TOKEN",     # A4: Expose fake AWS keys / SSH keys pointing to decoy
]

ACTION_DESCRIPTIONS = {
    "SHUFFLE_TOPOLOGY": "Rotated IPs and ports across uncompromised neighbor nodes",
    "MORPH_SERVICE_BANNER": "Morphed service personality to high-interaction CVE bait",
    "ISOLATE_IN_BUBBLE": "Quarantined compromised node and spawned dynamic deception bubble decoys",
    "INJECT_TARPIT_DELAY": "Injected 800ms tarpit delay into responses to stall automated tools",
    "PLANT_HONEY_TOKEN": "Planted high-value SSH/AWS honey-tokens pointing into internal decoy trap",
}

STAGES = ["RECON", "BRUTE_FORCE", "EXPLOIT", "LATERAL"]
SERVICES = ["WEB", "SSH", "DB", "CACHE"]
AGGRESSIONS = ["LOW", "HIGH"]


def generate_state_name(stage: int, service: str, aggression: str) -> str:
    stage_str = STAGES[stage] if 0 <= stage < len(STAGES) else "RECON"
    service_str = service.upper() if service.upper() in SERVICES else "WEB"
    agg_str = "HIGH" if aggression.upper() == "HIGH" else "LOW"
    return f"{stage_str}_{service_str}_{agg_str}"


class RlMtdAgent:
    """Tabular Q-Learning & Game-Theoretic MTD Policy Engine."""

    ACTIONS = ACTIONS
    STAGES = STAGES
    SERVICES = SERVICES
    AGGRESSIONS = AGGRESSIONS

    def __init__(
        self,
        alpha: float = CONFIG.RL_ALPHA,
        gamma: float = CONFIG.RL_GAMMA,
        epsilon: float = CONFIG.RL_EPSILON_START,
        epsilon_min: float = CONFIG.RL_EPSILON_MIN,
        epsilon_decay: float = CONFIG.RL_EPSILON_DECAY,
    ):
        self.alpha = alpha
        self.gamma = gamma
        self.epsilon = epsilon
        self.epsilon_min = epsilon_min
        self.epsilon_decay = epsilon_decay

        # Enumerate all 32 possible states
        self.state_names: List[str] = []
        self.state_to_idx: Dict[str, int] = {}
        idx = 0
        for s in STAGES:
            for srv in SERVICES:
                for agg in AGGRESSIONS:
                    name = f"{s}_{srv}_{agg}"
                    self.state_names.append(name)
                    self.state_to_idx[name] = idx
                    idx += 1

        self.num_states = len(self.state_names)
        self.num_actions = len(ACTIONS)

        # Initialize Q-table with optimistic small values to encourage initial exploration
        self.q_table = np.ones((self.num_states, self.num_actions), dtype=np.float64) * 5.0

        # Heuristic priors:
        # If in RECON -> prefer SHUFFLE_TOPOLOGY (A0) or TARPIT (A3)
        # If in EXPLOIT -> prefer ISOLATE_IN_BUBBLE (A2) or MORPH (A1)
        # If in BRUTE_FORCE -> prefer TARPIT (A3) or PLANT_HONEY_TOKEN (A4)
        # If in LATERAL -> prefer ISOLATE_IN_BUBBLE (A2)
        for state_name, s_idx in self.state_to_idx.items():
            if state_name.startswith("RECON"):
                self.q_table[s_idx, 0] += 10.0  # SHUFFLE_TOPOLOGY
                self.q_table[s_idx, 3] += 8.0   # TARPIT
            elif state_name.startswith("EXPLOIT"):
                self.q_table[s_idx, 2] += 15.0  # ISOLATE_IN_BUBBLE
                self.q_table[s_idx, 1] += 10.0  # MORPH
            elif state_name.startswith("LATERAL"):
                self.q_table[s_idx, 2] += 18.0  # ISOLATE_IN_BUBBLE
                self.q_table[s_idx, 4] += 12.0  # PLANT_HONEY_TOKEN
            elif state_name.startswith("BRUTE_FORCE"):
                self.q_table[s_idx, 3] += 12.0  # TARPIT
                self.q_table[s_idx, 4] += 10.0  # HONEY_TOKEN

        # Metrics history
        self.reward_history: List[float] = [0.0]
        self.cumulative_reward: float = 0.0
        self.total_decisions: int = 0
        self.action_counts: Dict[str, int] = {a: 0 for a in ACTIONS}

    def get_state_index(self, state_name: str) -> int:
        return self.state_to_idx.get(state_name, 0)

    def select_action(self, state_name: str) -> Tuple[int, str, float]:
        """Epsilon-greedy action selection."""
        s_idx = self.get_state_index(state_name)

        if random.random() < self.epsilon:
            action_idx = random.randint(0, self.num_actions - 1)
        else:
            action_idx = int(np.argmax(self.q_table[s_idx]))

        action_name = ACTIONS[action_idx]
        q_val = float(self.q_table[s_idx, action_idx])
        self.action_counts[action_name] += 1
        self.total_decisions += 1
        return action_idx, action_name, q_val

    def update(
        self,
        state_name: str,
        action_idx: int,
        reward: float,
        next_state_name: str,
    ) -> float:
        """Q-Learning Bellman update step."""
        s_idx = self.get_state_index(state_name)
        next_s_idx = self.get_state_index(next_state_name)

        old_q = self.q_table[s_idx, action_idx]
        max_next_q = np.max(self.q_table[next_s_idx])

        # Q(s, a) <- Q(s, a) + alpha * [r + gamma * max_a' Q(s', a') - Q(s, a)]
        new_q = old_q + self.alpha * (reward + self.gamma * max_next_q - old_q)
        self.q_table[s_idx, action_idx] = new_q

        # Decay epsilon
        if self.epsilon > self.epsilon_min:
            self.epsilon = max(self.epsilon_min, self.epsilon * self.epsilon_decay)

        # Track rewards
        self.cumulative_reward += reward
        self.reward_history.append(round(self.cumulative_reward, 2))
        if len(self.reward_history) > 100:
            self.reward_history.pop(0)

        return float(new_q)

    def get_q_matrix(self) -> Dict[str, Any]:
        """Export serialized Q-table and metrics for UI visualization."""
        # Top 12 most active/relevant states to display in UI heatmap
        selected_states = [
            "RECON_WEB_LOW", "RECON_WEB_HIGH", "RECON_SSH_LOW", "RECON_SSH_HIGH",
            "BRUTE_FORCE_SSH_LOW", "BRUTE_FORCE_SSH_HIGH", "BRUTE_FORCE_CACHE_HIGH",
            "EXPLOIT_WEB_LOW", "EXPLOIT_WEB_HIGH", "EXPLOIT_DB_HIGH",
            "LATERAL_SSH_HIGH", "LATERAL_DB_HIGH"
        ]
        matrix = []
        for s in selected_states:
            s_idx = self.get_state_index(s)
            matrix.append([round(float(v), 2) for v in self.q_table[s_idx]])

        return {
            "states": selected_states,
            "actions": ACTIONS,
            "matrix": matrix,
            "cumulative_rewards": self.reward_history[-30:],
            "total_decisions": self.total_decisions,
            "epsilon": round(self.epsilon, 3),
            "action_counts": self.action_counts,
        }
