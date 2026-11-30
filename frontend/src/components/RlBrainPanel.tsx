import React, { useState, useMemo } from 'react';
import { QTableData } from '../types/swarm';

interface RlBrainPanelProps {
  qTable: QTableData | null;
}

const ACTION_COLUMNS = [
  { key: 'SHUFFLE_TOPOLOGY', short: 'Shuffle', desc: 'Rotate IPs & ports across 1-hop neighbors' },
  { key: 'MORPH_SERVICE_BANNER', short: 'Morph', desc: 'Switch service banner to high-interaction CVE bait' },
  { key: 'ISOLATE_IN_BUBBLE', short: 'Bubble', desc: 'Sever production links & spawn decoy bubble' },
  { key: 'INJECT_TARPIT_DELAY', short: 'Tarpit', desc: 'Inject artificial latency to stall automated tools' },
  { key: 'PLANT_HONEY_TOKEN', short: 'Token', desc: 'Expose synthetic SSH/AWS credential traps' },
];

const SERVICE_FILTERS = ['ALL', 'WEB', 'SSH', 'DB', 'CACHE'] as const;

function formatReadableState(raw: string): string {
  // Backend generates: STAGE_SERVICE_AGGRESSION, where STAGE can be BRUTE_FORCE
  const parts = raw.split('_');
  const aggression = parts.pop() || '';
  const service = parts.pop() || '';
  const stage = parts.join(' ').toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());
  const aggLabel = aggression === 'HIGH' ? 'High' : 'Low';
  return `${stage} · ${service} (${aggLabel})`;
}

export const RlBrainPanel: React.FC<RlBrainPanelProps> = ({ qTable }) => {
  const [serviceFilter, setServiceFilter] =
    useState<(typeof SERVICE_FILTERS)[number]>('ALL');

  const allValues = qTable?.matrix?.flat() || [0];
  const minQ = Math.min(...allValues);
  const maxQ = Math.max(...allValues);

  const rewardSeries = useMemo(() => {
    const raw = qTable?.cumulative_rewards;
    if (!raw || raw.length === 0) return [0];
    return raw.slice(-40);
  }, [qTable]);

  const sparklinePath = useMemo(() => {
    const width = 320;
    const height = 54;
    const pad = 4;
    const minV = Math.min(...rewardSeries);
    const maxV = Math.max(...rewardSeries);
    const range = maxV === minV ? 1 : maxV - minV;

    const points = rewardSeries.map((val, i) => {
      const x =
        rewardSeries.length === 1
          ? width / 2
          : pad + (i / (rewardSeries.length - 1)) * (width - pad * 2);
      const y = height - pad - ((val - minV) / range) * (height - pad * 2);
      return { x, y };
    });

    const line = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
    const area = `${line} L ${points[points.length - 1].x.toFixed(1)} ${height} L ${points[0].x.toFixed(1)} ${height} Z`;
    return { line, area, latest: rewardSeries[rewardSeries.length - 1] };
  }, [rewardSeries]);

  const filteredRows = useMemo(() => {
    if (!qTable) return [];
    return qTable.states
      .map((stateName, idx) => ({ stateName, row: qTable.matrix[idx] || [] }))
      .filter((item) =>
        serviceFilter === 'ALL' ? true : item.stateName.includes(`_${serviceFilter}_`)
      );
  }, [qTable, serviceFilter]);

  const getCellStyle = (val: number, isBest: boolean) => {
    const norm = maxQ === minQ ? 0.2 : Math.max(0, Math.min(1, (val - minQ) / (maxQ - minQ)));
    if (isBest) {
      return 'bg-amber-signal/25 text-ink font-semibold ring-1 ring-amber-signal/60';
    }
    if (norm > 0.65) return 'bg-mint-signal/20 text-mint-signal';
    if (norm > 0.35) return 'bg-elevated text-ink-secondary';
    return 'bg-void/80 text-ink-muted';
  };

  return (
    <div className="flex flex-col h-full min-h-0 overflow-y-auto custom-scrollbar select-text">
      {/* Policy summary & Reward Curve */}
      <div className="p-4 border-b border-hairline shrink-0">
        <div className="flex items-center justify-between mb-2">
          <div>
            <h3 className="text-xs font-semibold text-ink">Cumulative reward</h3>
            <p className="text-[11px] text-ink-muted">
              {qTable ? `${qTable.total_decisions} policy decisions · ε = ${qTable.epsilon.toFixed(2)}` : 'Waiting for RL agent'}
            </p>
          </div>
          <span className="font-mono text-sm font-semibold text-mint-signal tabular-nums">
            {sparklinePath.latest.toFixed(1)} pts
          </span>
        </div>

        <div className="rounded-lg bg-void border border-hairline p-2">
          <svg viewBox="0 0 320 54" className="w-full h-14 overflow-visible" aria-label="Reward curve">
            <defs>
              <linearGradient id="rewardFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#38C69D" stopOpacity="0.28" />
                <stop offset="100%" stopColor="#38C69D" stopOpacity="0.0" />
              </linearGradient>
            </defs>
            <path d={sparklinePath.area} fill="url(#rewardFill)" />
            <path d={sparklinePath.line} fill="none" stroke="#38C69D" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </div>
      </div>

      {/* Q-Table Heatmap */}
      <div className="p-4 flex-1">
        <div className="flex items-center justify-between gap-2 mb-3">
          <h3 className="text-xs font-semibold text-ink">Q(s, a) policy matrix</h3>
          <div className="flex items-center gap-1">
            {SERVICE_FILTERS.map((srv) => (
              <button
                key={srv}
                type="button"
                onClick={() => setServiceFilter(srv)}
                className={`px-2 py-0.5 rounded text-[11px] font-medium transition-colors ${
                  serviceFilter === srv
                    ? 'bg-elevated text-ink border border-hairline'
                    : 'text-ink-muted hover:text-ink'
                }`}
              >
                {srv === 'ALL' ? 'All' : srv}
              </button>
            ))}
          </div>
        </div>

        {qTable && filteredRows.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-xs">
              <thead>
                <tr className="border-b border-hairline text-ink-muted">
                  <th className="py-2 pr-2 text-left font-medium">Attacker state</th>
                  {ACTION_COLUMNS.map((col) => (
                    <th
                      key={col.key}
                      className="py-2 px-1 text-center font-medium"
                      title={col.desc}
                    >
                      {col.short}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline/50">
                {filteredRows.map(({ stateName, row }) => {
                  const maxInRow = Math.max(...row);
                  return (
                    <tr key={stateName} className="hover:bg-elevated/40">
                      <td className="py-1.5 pr-2 text-ink-secondary font-medium whitespace-nowrap">
                        {formatReadableState(stateName)}
                      </td>
                      {row.map((val, colIdx) => {
                        const isBest = val === maxInRow && val > 0;
                        return (
                          <td key={colIdx} className="py-1 px-0.5">
                            <div
                              className={`py-1 rounded text-center font-mono text-[11px] tabular-nums ${getCellStyle(
                                val,
                                isBest
                              )}`}
                              title={`${ACTION_COLUMNS[colIdx]?.desc || ''}: ${val.toFixed(2)}`}
                            >
                              {val.toFixed(1)}
                            </div>
                          </td>
                        );
                      })}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="py-10 text-center text-xs text-ink-muted">
            Connecting to RL decision engine...
          </div>
        )}

        {/* Action Legend */}
        <div className="mt-4 pt-3 border-t border-hairline grid grid-cols-1 gap-1.5 text-xs text-ink-muted">
          {ACTION_COLUMNS.map((col) => (
            <div key={col.key} className="flex items-baseline gap-2">
              <span className="font-medium text-ink w-14 shrink-0">{col.short}</span>
              <span>{col.desc}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
