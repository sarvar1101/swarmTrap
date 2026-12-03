import { useEffect, useRef, useState, useCallback } from 'react';
import {
  SwarmStateSync,
  SwarmEvent,
  QTableData,
  AttackScenario,
  SwarmNode,
  SwarmLink,
} from '../types/swarm';

const TOKEN_STORAGE_KEY = 'swarmtrap_api_token';

const DEFAULT_SYNC: SwarmStateSync = {
  type: 'SWARM_STATE_SYNC',
  timestamp: Date.now() / 1000,
  metrics: {
    active_nodes: 36,
    isolated_bubbles: 0,
    mutations_executed: 0,
    attacker_dwell_time_sec: 0,
    captured_ttps_count: 0,
  },
  nodes: [],
  links: [],
};

function getInitialToken(): string {
  const envToken = (import.meta.env.VITE_SWARMTRAP_API_TOKEN as string | undefined)?.trim();
  if (envToken) return envToken;
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY)?.trim() || '';
  } catch {
    return '';
  }
}

/**
 * Assign deterministic, structured 2D/3D tier coordinates so the mesh is immediately
 * legible (DMZ left, App Tier center, Crown Jewel right) without chaotic force overlap.
 */
function assignTierCoordinates(
  node: SwarmNode,
  tierIndex: number,
  tierTotal: number
): SwarmNode {
  const clusterX =
    node.cluster === 'DMZ' ? -230 : node.cluster === 'APP_TIER' ? 0 : 230;

  const cols = node.cluster === 'CROWN_JEWEL' ? 2 : 3;
  const rows = Math.ceil(tierTotal / cols);
  const col = tierIndex % cols;
  const row = Math.floor(tierIndex / cols);

  const spacingX = 68;
  const spacingY = 62;
  const offsetX = (row % 2 === 1 ? spacingX * 0.45 : 0) - ((cols - 1) * spacingX) / 2;
  const offsetY = -((rows - 1) * spacingY) / 2;

  const x = clusterX + offsetX + col * spacingX;
  const y = offsetY + row * spacingY;
  const angle = (tierIndex / Math.max(1, tierTotal)) * Math.PI * 2;
  const z = Math.sin(angle) * 45 + (col - 1) * 18;

  return {
    ...node,
    x,
    y,
    z,
  };
}

export function useSwarmSocket() {
  const [stateSync, setStateSync] = useState<SwarmStateSync>(DEFAULT_SYNC);
  const [topologyVersion, setTopologyVersion] = useState<number>(0);
  const [events, setEvents] = useState<SwarmEvent[]>([]);
  const [qTable, setQTable] = useState<QTableData | null>(null);
  const [isConnected, setIsConnected] = useState<boolean>(false);
  const [activeAttack, setActiveAttack] = useState<AttackScenario | null>(null);
  const [pheromoneDecayRate, setPheromoneDecayRate] = useState<number>(0.05);

  const [apiToken, setApiTokenState] = useState<string>(getInitialToken);
  const [needsToken, setNeedsToken] = useState<boolean>(() => !getInitialToken());
  const [authError, setAuthError] = useState<string | null>(null);

  const apiTokenRef = useRef<string>(apiToken);
  apiTokenRef.current = apiToken;

  const nodesMapRef = useRef<Map<string, SwarmNode>>(new Map());
  const linksMapRef = useRef<Map<string, SwarmLink>>(new Map());
  const nodesArrayRef = useRef<SwarmNode[]>([]);
  const linksArrayRef = useRef<SwarmLink[]>([]);

  const lastSyncTimeRef = useRef<number>(0);
  const pendingSyncRef = useRef<SwarmStateSync | null>(null);
  const syncTimerRef = useRef<number | null>(null);
  const qTableTimerRef = useRef<number | null>(null);
  const decayTimerRef = useRef<number | null>(null);
  const attackBadgeTimerRef = useRef<number | null>(null);

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<number | null>(null);

  const applyStateSync = useCallback((rawSync: SwarmStateSync) => {
    const incomingNodeIds = new Set<string>();
    let topologyChanged = false;

    const tierBuckets: Record<string, SwarmNode[]> = {
      DMZ: [],
      APP_TIER: [],
      CROWN_JEWEL: [],
    };
    for (const rawNode of rawSync.nodes) {
      if (!rawNode.id.startsWith('decoy') && rawNode.status !== 'BUBBLE_DECOY') {
        tierBuckets[rawNode.cluster]?.push(rawNode);
      }
    }

    const decoyCountByParent = new Map<string, number>();

    for (const rawNode of rawSync.nodes) {
      incomingNodeIds.add(rawNode.id);
      const existing = nodesMapRef.current.get(rawNode.id);

      if (existing) {
        existing.status = rawNode.status;
        existing.ip = rawNode.ip;
        existing.service = rawNode.service;
        existing.ports = rawNode.ports;
        existing.pheromone = rawNode.pheromone;
        existing.in_bubble = rawNode.in_bubble;
        existing.cluster = rawNode.cluster;
      } else {
        topologyChanged = true;

        if (rawNode.id.startsWith('decoy') || rawNode.status === 'BUBBLE_DECOY') {
          let parentNode: SwarmNode | undefined;
          for (const l of rawSync.links) {
            const src = typeof l.source === 'object' ? (l.source as SwarmNode).id : l.source;
            const tgt = typeof l.target === 'object' ? (l.target as SwarmNode).id : l.target;
            if (src === rawNode.id && nodesMapRef.current.has(tgt) && !tgt.startsWith('decoy')) {
              parentNode = nodesMapRef.current.get(tgt);
              break;
            }
            if (tgt === rawNode.id && nodesMapRef.current.has(src) && !src.startsWith('decoy')) {
              parentNode = nodesMapRef.current.get(src);
              break;
            }
          }

          if (parentNode && parentNode.x !== undefined && parentNode.y !== undefined) {
            const idx = decoyCountByParent.get(parentNode.id) ?? 0;
            decoyCountByParent.set(parentNode.id, idx + 1);
            const angle = (idx / 5) * Math.PI * 2 - Math.PI / 2;
            const orbit = 38;
            nodesMapRef.current.set(rawNode.id, {
              ...rawNode,
              x: parentNode.x + Math.cos(angle) * orbit,
              y: parentNode.y + Math.sin(angle) * orbit,
              z: (parentNode.z ?? 0) + Math.sin(angle * 2) * 20,
            });
          } else {
            nodesMapRef.current.set(rawNode.id, assignTierCoordinates(rawNode, 0, 1));
          }
        } else {
          const bucket = tierBuckets[rawNode.cluster] || [];
          const idx = Math.max(0, bucket.findIndex((n) => n.id === rawNode.id));
          nodesMapRef.current.set(
            rawNode.id,
            assignTierCoordinates(rawNode, idx, bucket.length || 1)
          );
        }
      }
    }

    for (const id of Array.from(nodesMapRef.current.keys())) {
      if (!incomingNodeIds.has(id)) {
        nodesMapRef.current.delete(id);
        topologyChanged = true;
      }
    }

    const incomingLinkKeys = new Set<string>();
    for (const rawLink of rawSync.links) {
      const srcId = typeof rawLink.source === 'object' ? (rawLink.source as SwarmNode).id : rawLink.source;
      const tgtId = typeof rawLink.target === 'object' ? (rawLink.target as SwarmNode).id : rawLink.target;
      const linkKey = `${srcId}->${tgtId}`;
      incomingLinkKeys.add(linkKey);

      const existingLink = linksMapRef.current.get(linkKey);
      if (existingLink) {
        existingLink.traffic_intensity = rawLink.traffic_intensity;
        existingLink.type = rawLink.type;
      } else {
        topologyChanged = true;
        linksMapRef.current.set(linkKey, {
          source: srcId,
          target: tgtId,
          type: rawLink.type,
          traffic_intensity: rawLink.traffic_intensity,
        });
      }
    }

    for (const key of Array.from(linksMapRef.current.keys())) {
      if (!incomingLinkKeys.has(key)) {
        linksMapRef.current.delete(key);
        topologyChanged = true;
      }
    }

    if (topologyChanged || nodesArrayRef.current.length === 0) {
      nodesArrayRef.current = Array.from(nodesMapRef.current.values());
      linksArrayRef.current = Array.from(linksMapRef.current.values());
      setTopologyVersion((v) => v + 1);
    }

    if (typeof rawSync.pheromone_decay_rate === 'number') {
      setPheromoneDecayRate(rawSync.pheromone_decay_rate);
    }

    setStateSync({
      type: 'SWARM_STATE_SYNC',
      timestamp: rawSync.timestamp,
      pheromone_decay_rate: rawSync.pheromone_decay_rate,
      metrics: rawSync.metrics,
      nodes: nodesArrayRef.current,
      links: linksArrayRef.current,
    });
  }, []);

  const queueStateSync = useCallback(
    (rawSync: SwarmStateSync) => {
      const now = Date.now();
      const elapsed = now - lastSyncTimeRef.current;

      if (elapsed >= 200) {
        lastSyncTimeRef.current = now;
        applyStateSync(rawSync);
      } else {
        pendingSyncRef.current = rawSync;
        if (!syncTimerRef.current) {
          syncTimerRef.current = window.setTimeout(() => {
            syncTimerRef.current = null;
            if (pendingSyncRef.current) {
              lastSyncTimeRef.current = Date.now();
              applyStateSync(pendingSyncRef.current);
              pendingSyncRef.current = null;
            }
          }, 200 - elapsed);
        }
      }
    },
    [applyStateSync]
  );

  const fetchQTable = useCallback(async () => {
    try {
      const res = await fetch('/api/qtable');
      if (res.ok) {
        const data = await res.json();
        setQTable(data);
      }
    } catch {
      // Backend might be restarting
    }
  }, []);

  const scheduleQTableFetch = useCallback(() => {
    if (qTableTimerRef.current) return;
    qTableTimerRef.current = window.setTimeout(() => {
      qTableTimerRef.current = null;
      fetchQTable();
    }, 650);
  }, [fetchQTable]);

  const connect = useCallback(() => {
    const token = apiTokenRef.current.trim();
    if (!token) {
      setIsConnected(false);
      setNeedsToken(true);
      return;
    }

    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      return;
    }

    if (reconnectTimeoutRef.current) {
      clearTimeout(reconnectTimeoutRef.current);
      reconnectTimeoutRef.current = null;
    }

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const host = window.location.host;
    const wsUrl = `${protocol}//${host}/ws/swarm?token=${encodeURIComponent(token)}`;

    try {
      const ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        setIsConnected(true);
        setNeedsToken(false);
        setAuthError(null);
        fetchQTable();
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === 'SWARM_STATE_SYNC') {
            queueStateSync(msg);
          } else if (msg.type === 'SWARM_EVENT') {
            const stampedEvent: SwarmEvent = {
              ...msg,
              timestamp: msg.timestamp ?? Date.now() / 1000,
            };
            setEvents((prev) => [stampedEvent, ...prev.slice(0, 119)]);
            scheduleQTableFetch();
          } else if (msg.type === 'ERROR') {
            setAuthError(msg.detail || 'Command rejected by server');
          }
        } catch (err) {
          console.error('Failed to parse websocket message', err);
        }
      };

      ws.onclose = (ev) => {
        setIsConnected(false);
        wsRef.current = null;

        if (ev.code === 1008) {
          setNeedsToken(true);
          setAuthError(ev.reason || 'Invalid or missing API token');
          return;
        }

        reconnectTimeoutRef.current = window.setTimeout(connect, 2000);
      };

      ws.onerror = () => {
        ws.close();
      };

      wsRef.current = ws;
    } catch (err) {
      console.error('WebSocket connection error', err);
      reconnectTimeoutRef.current = window.setTimeout(connect, 3000);
    }
  }, [fetchQTable, queueStateSync, scheduleQTableFetch]);

  const submitApiToken = useCallback(
    (nextToken: string) => {
      const clean = nextToken.trim();
      apiTokenRef.current = clean;
      setApiTokenState(clean);
      setAuthError(null);
      try {
        if (clean) {
          window.sessionStorage.setItem(TOKEN_STORAGE_KEY, clean);
        } else {
          window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
        }
      } catch {
        // Ignore storage restriction
      }

      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
        wsRef.current = null;
      }

      if (clean) {
        setNeedsToken(false);
        connect();
      } else {
        setNeedsToken(true);
      }
    },
    [connect]
  );

  useEffect(() => {
    connect();
    return () => {
      if (reconnectTimeoutRef.current) clearTimeout(reconnectTimeoutRef.current);
      if (syncTimerRef.current) clearTimeout(syncTimerRef.current);
      if (qTableTimerRef.current) clearTimeout(qTableTimerRef.current);
      if (decayTimerRef.current) clearTimeout(decayTimerRef.current);
      if (attackBadgeTimerRef.current) clearTimeout(attackBadgeTimerRef.current);
      if (wsRef.current) {
        wsRef.current.onclose = null;
        wsRef.current.close();
      }
    };
  }, [connect]);

  useEffect(() => {
    if (!isConnected) return;
    const qInterval = window.setInterval(fetchQTable, 3000);
    return () => window.clearInterval(qInterval);
  }, [isConnected, fetchQTable]);

  const sendCommand = useCallback((cmdObj: Record<string, unknown>) => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(cmdObj));
      return;
    }

    const token = apiTokenRef.current.trim();
    if (!token) {
      setNeedsToken(true);
      return;
    }

    let endpoint = '/api/attack';
    let body: string | undefined;

    if (cmdObj.command === 'RESET_SWARM') {
      endpoint = '/api/reset';
      body = undefined;
    } else if (cmdObj.command === 'SET_PHEROMONE_DECAY') {
      endpoint = '/api/decay';
      body = JSON.stringify({
        decay_rate: cmdObj.decay_rate,
      });
    } else if (cmdObj.command === 'MANUAL_BITE') {
      endpoint = '/api/attack';
      body = JSON.stringify({
        scenario: 'MANUAL_BITE',
        target_node: cmdObj.target_node ?? null,
      });
    } else {
      endpoint = '/api/attack';
      body = JSON.stringify({
        scenario: cmdObj.scenario || 'CVE_EXPLOIT_CHAIN',
        target_node: cmdObj.target_node ?? null,
      });
    }

    fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': token,
      },
      body,
    })
      .then((res) => {
        if (res.status === 401 || res.status === 503) {
          setNeedsToken(true);
          setAuthError('Authentication required or token rejected');
        }
      })
      .catch(console.error);
  }, []);

  const launchAttack = useCallback(
    (scenario: AttackScenario, targetNode?: string) => {
      setActiveAttack(scenario);
      if (attackBadgeTimerRef.current) clearTimeout(attackBadgeTimerRef.current);
      attackBadgeTimerRef.current = window.setTimeout(() => {
        setActiveAttack(null);
      }, 3200);

      sendCommand({
        command: 'LAUNCH_SIMULATED_ATTACK',
        scenario,
        target_node: targetNode,
      });
    },
    [sendCommand]
  );

  const resetSwarm = useCallback(() => {
    setActiveAttack(null);
    pendingSyncRef.current = null;
    if (syncTimerRef.current) {
      clearTimeout(syncTimerRef.current);
      syncTimerRef.current = null;
    }
    sendCommand({ command: 'RESET_SWARM' });
    nodesMapRef.current.clear();
    linksMapRef.current.clear();
    nodesArrayRef.current = [];
    linksArrayRef.current = [];
    setStateSync((prev) => ({
      ...DEFAULT_SYNC,
      timestamp: Date.now() / 1000,
      pheromone_decay_rate: prev.pheromone_decay_rate,
    }));
    setEvents([]);
    setTopologyVersion((v) => v + 1);
    fetchQTable();
  }, [sendCommand, fetchQTable]);

  const manualBite = useCallback(
    (targetNode: string) => {
      launchAttack('MANUAL_BITE', targetNode);
    },
    [launchAttack]
  );

  const setPheromoneDecay = useCallback(
    (rate: number) => {
      const clamped = Math.min(1.0, Math.max(0.01, rate));
      setPheromoneDecayRate(clamped);
      if (decayTimerRef.current) clearTimeout(decayTimerRef.current);
      decayTimerRef.current = window.setTimeout(() => {
        sendCommand({
          command: 'SET_PHEROMONE_DECAY',
          decay_rate: clamped,
        });
      }, 120);
    },
    [sendCommand]
  );

  const clearEvents = useCallback(() => {
    setEvents([]);
  }, []);

  const dismissError = useCallback(() => {
    setAuthError(null);
  }, []);

  return {
    stateSync,
    topologyVersion,
    events,
    qTable,
    isConnected,
    activeAttack,
    pheromoneDecayRate,
    needsToken,
    authError,
    submitApiToken,
    dismissError,
    launchAttack,
    resetSwarm,
    manualBite,
    setPheromoneDecay,
    clearEvents,
  };
}
