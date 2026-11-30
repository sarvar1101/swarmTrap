import React, { useMemo } from 'react';
import { SwarmNode, SwarmLink } from '../types/swarm';
import { Shield, Zap, AlertTriangle, X } from 'lucide-react';

interface NodeInspectorProps {
  node: SwarmNode | null;
  allNodes: SwarmNode[];
  links: SwarmLink[];
  onSelectNode: (node: SwarmNode | null) => void;
  onSimulateBite: (nodeId: string) => void;
}

const CLUSTER_LABELS: Record<string, string> = {
  DMZ: 'DMZ Perimeter',
  APP_TIER: 'App Tier',
  CROWN_JEWEL: 'Crown Jewel',
};

export const NodeInspector: React.FC<NodeInspectorProps> = ({
  node,
  allNodes,
  links,
  onSelectNode,
  onSimulateBite,
}) => {
  const neighbors = useMemo(() => {
    if (!node) return [];
    const ids = new Set<string>();
    for (const l of links) {
      const src = typeof l.source === 'object' ? l.source.id : l.source;
      const tgt = typeof l.target === 'object' ? l.target.id : l.target;
      if (src === node.id) ids.add(tgt);
      if (tgt === node.id) ids.add(src);
    }
    return allNodes.filter((n) => ids.has(n.id));
  }, [node, allNodes, links]);

  if (!node) {
    return (
      <div className="p-5 flex flex-col items-center justify-center text-center h-full">
        <Shield className="w-8 h-8 text-ink-muted mb-2.5 opacity-60" />
        <h3 className="text-sm font-medium text-ink">No node selected</h3>
        <p className="text-xs text-ink-muted mt-1 max-w-[260px]">
          Click any hexagon or decoy satellite on the mesh to inspect its live service banner, open ports, and neighbor edges.
        </p>
      </div>
    );
  }

  const pheromonePct = Math.round(node.pheromone * 100);

  return (
    <div className="p-4 space-y-4 overflow-y-auto h-full custom-scrollbar select-text">
      {/* Header */}
      <div className="flex items-start justify-between gap-2 pb-3 border-b border-hairline">
        <div>
          <div className="flex items-center gap-2">
            <h3 className="text-base font-semibold font-mono text-ink">{node.id}</h3>
            <span className="px-2 py-0.5 rounded bg-elevated border border-hairline text-[11px] font-medium text-ink-secondary">
              {node.status}
            </span>
          </div>
          <p className="text-xs text-ink-muted mt-0.5">
            {CLUSTER_LABELS[node.cluster] || node.cluster}
          </p>
        </div>

        <button
          type="button"
          onClick={() => onSelectNode(null)}
          className="p-1 rounded hover:bg-elevated text-ink-muted hover:text-ink transition-colors"
          aria-label="Clear node selection"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Primary CTA */}
      <button
        type="button"
        onClick={() => onSimulateBite(node.id)}
        className="w-full py-2 px-3 rounded-md bg-coral-signal hover:bg-coral-signal/90 text-void font-semibold text-xs flex items-center justify-center gap-2 transition-colors cursor-pointer"
      >
        <Zap className="w-3.5 h-3.5" />
        <span>Trigger bite on {node.id}</span>
      </button>

      {node.in_bubble && (
        <div className="p-3 rounded-lg bg-iris-signal/10 border border-iris-signal/40 text-xs text-ink flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 text-iris-signal shrink-0 mt-0.5" />
          <div>
            <div className="font-medium">Quarantined in deception bubble</div>
            <div className="text-ink-secondary mt-0.5">
              Production edges severed. Incoming probes redirect into synthetic decoy neighbors.
            </div>
          </div>
        </div>
      )}

      {/* Telemetry details */}
      <dl className="space-y-3 text-xs">
        <div className="flex items-center justify-between">
          <dt className="text-ink-muted">Virtual IP</dt>
          <dd className="font-mono font-medium text-mint-signal">{node.ip}</dd>
        </div>

        <div>
          <div className="flex items-center justify-between mb-1">
            <dt className="text-ink-muted">Pheromone level</dt>
            <dd className="font-mono tabular-nums text-ink">{pheromonePct}%</dd>
          </div>
          <div className="w-full h-2 rounded-full bg-void border border-hairline overflow-hidden">
            <div
              className="h-full bg-amber-signal transition-[width] duration-200"
              style={{ width: `${pheromonePct}%` }}
            />
          </div>
        </div>

        <div>
          <dt className="text-ink-muted mb-1.5">Exposed ports</dt>
          <dd className="flex flex-wrap gap-1.5">
            {node.ports.map((port) => (
              <span
                key={port}
                className="px-2 py-0.5 rounded bg-elevated border border-hairline font-mono text-xs text-amber-signal"
              >
                :{port}
              </span>
            ))}
          </dd>
        </div>

        <div>
          <dt className="text-ink-muted mb-1.5">Active service banner</dt>
          <dd className="p-2.5 rounded-md bg-void border border-hairline font-mono text-xs text-ink leading-relaxed break-words">
            {node.service}
          </dd>
        </div>

        <div>
          <dt className="text-ink-muted mb-1.5">
            Mesh neighbors ({neighbors.length})
          </dt>
          <dd className="flex flex-wrap gap-1.5">
            {neighbors.length === 0 ? (
              <span className="text-ink-muted">No active links</span>
            ) : (
              neighbors.map((nb) => (
                <button
                  key={nb.id}
                  type="button"
                  onClick={() => onSelectNode(nb)}
                  className="px-2 py-1 rounded bg-elevated hover:bg-hairline/70 border border-hairline font-mono text-xs text-ink-secondary hover:text-ink transition-colors cursor-pointer"
                >
                  {nb.id}
                </button>
              ))
            )}
          </dd>
        </div>
      </dl>
    </div>
  );
};
