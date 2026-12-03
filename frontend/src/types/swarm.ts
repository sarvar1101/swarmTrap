export type NodeStatus = 'NORMAL' | 'PROBED' | 'COMPROMISED' | 'MUTATING' | 'BUBBLE_DECOY';
export type ClusterTier = 'DMZ' | 'APP_TIER' | 'CROWN_JEWEL';

export interface SwarmMetrics {
  active_nodes: number;
  isolated_bubbles: number;
  mutations_executed: number;
  attacker_dwell_time_sec: number;
  captured_ttps_count: number;
}

export interface SwarmNode {
  id: string;
  ip: string;
  cluster: ClusterTier;
  status: NodeStatus;
  service: string;
  ports: number[];
  pheromone: number;
  in_bubble: boolean;
  x?: number;
  y?: number;
  z?: number;
  vx?: number;
  vy?: number;
  vz?: number;
}

export interface SwarmLink {
  source: string | SwarmNode;
  target: string | SwarmNode;
  type: 'NORMAL_LINK' | 'BUBBLE_LINK';
  traffic_intensity: number;
}

export interface SwarmStateSync {
  type: 'SWARM_STATE_SYNC';
  timestamp: number;
  pheromone_decay_rate?: number;
  metrics: SwarmMetrics;
  nodes: SwarmNode[];
  links: SwarmLink[];
}

export interface MitreTtp {
  id: string;
  name: string;
  payload_snippet: string;
  tactic?: string;
}

export interface RlDecision {
  state: string;
  action: string;
  q_value: number;
  reward_delta: number;
  mutation_summary: string;
}

export interface SwarmEvent {
  type: 'SWARM_EVENT';
  event_id: string;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  category: string;
  source_ip: string;
  target_node: string;
  mitre_ttp: MitreTtp;
  rl_decision: RlDecision;
  timestamp?: number;
}

export interface QTableData {
  states: string[];
  actions: string[];
  matrix: number[][];
  cumulative_rewards: number[];
  total_decisions: number;
  epsilon: number;
  action_counts: Record<string, number>;
}

export type AttackScenario = 
  | 'NMAP_SYN_STORM'
  | 'CVE_EXPLOIT_CHAIN'
  | 'APT_LATERAL_MOVEMENT'
  | 'MANUAL_BITE';
