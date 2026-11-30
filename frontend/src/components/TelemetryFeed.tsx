import React, { useState, useMemo } from 'react';
import { SwarmEvent } from '../types/swarm';
import { Activity, Pause, Play, Trash2 } from 'lucide-react';

interface TelemetryFeedProps {
  events: SwarmEvent[];
  onSelectNodeId: (nodeId: string) => void;
  onClearEvents: () => void;
}

type SeverityFilter = 'ALL' | 'CRITICAL' | 'WARNING' | 'INFO';

function formatEventTime(ts?: number): string {
  if (!ts) return '';
  const date = new Date(ts * 1000);
  return date.toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export const TelemetryFeed: React.FC<TelemetryFeedProps> = ({
  events,
  onSelectNodeId,
  onClearEvents,
}) => {
  const [isPaused, setIsPaused] = useState(false);
  const [frozenEvents, setFrozenEvents] = useState<SwarmEvent[] | null>(null);
  const [filter, setFilter] = useState<SeverityFilter>('ALL');

  const handleTogglePause = () => {
    if (isPaused) {
      setIsPaused(false);
      setFrozenEvents(null);
    } else {
      setIsPaused(true);
      setFrozenEvents(events);
    }
  };

  const displayEvents = isPaused && frozenEvents ? frozenEvents : events;
  const bufferedCount =
    isPaused && frozenEvents ? Math.max(0, events.length - frozenEvents.length) : 0;

  const filteredEvents = useMemo(() => {
    if (filter === 'ALL') return displayEvents;
    return displayEvents.filter((e) => e.severity === filter);
  }, [displayEvents, filter]);

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Stream toolbar */}
      <div className="px-4 py-2.5 border-b border-hairline flex flex-wrap items-center justify-between gap-2 shrink-0 bg-surface">
        <div className="flex items-center gap-1">
          {(['ALL', 'CRITICAL', 'WARNING', 'INFO'] as const).map((sev) => (
            <button
              key={sev}
              type="button"
              onClick={() => setFilter(sev)}
              className={`px-2 py-1 rounded text-xs font-medium transition-colors ${
                filter === sev
                  ? 'bg-elevated text-ink border border-hairline'
                  : 'text-ink-muted hover:text-ink'
              }`}
            >
              {sev === 'ALL'
                ? 'All'
                : sev === 'CRITICAL'
                ? 'Critical'
                : sev === 'WARNING'
                ? 'Warning'
                : 'Info'}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={handleTogglePause}
            className={`flex items-center gap-1 px-2.5 py-1 rounded border text-xs font-medium transition-colors ${
              isPaused
                ? 'bg-amber-signal/15 border-amber-signal/50 text-amber-signal'
                : 'bg-elevated border-hairline text-ink-secondary hover:text-ink'
            }`}
          >
            {isPaused ? (
              <>
                <Play className="w-3 h-3" />
                <span>Resume{bufferedCount > 0 ? ` (${bufferedCount})` : ''}</span>
              </>
            ) : (
              <>
                <Pause className="w-3 h-3" />
                <span>Pause</span>
              </>
            )}
          </button>

          {events.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setIsPaused(false);
                setFrozenEvents(null);
                onClearEvents();
              }}
              className="p-1.5 rounded border border-hairline bg-elevated text-ink-muted hover:text-coral-signal transition-colors"
              title="Clear stream"
              aria-label="Clear telemetry stream"
            >
              <Trash2 className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      {/* Scrollable Event List — never hijacks user scroll */}
      <div className="flex-1 overflow-y-auto p-3 space-y-2.5 custom-scrollbar select-text">
        {filteredEvents.length === 0 ? (
          <div className="flex flex-col items-center justify-center text-center py-14 px-4">
            <Activity className="w-7 h-7 text-ink-muted mb-2.5 opacity-60" />
            <p className="text-sm font-medium text-ink">
              {events.length === 0
                ? 'Listening on mesh ring buffer'
                : 'No events match this severity filter'}
            </p>
            <p className="text-xs text-ink-muted mt-1 max-w-[260px]">
              {events.length === 0
                ? 'Launch an attack scenario above or click any node on the mesh to trigger a bite.'
                : 'Switch back to All to inspect captured packet telemetry.'}
            </p>
          </div>
        ) : (
          filteredEvents.map((evt, idx) => {
            const isCritical = evt.severity === 'CRITICAL';
            const isWarn = evt.severity === 'WARNING';

            const accentBorder = isCritical
              ? 'border-l-coral-signal'
              : isWarn
              ? 'border-l-amber-signal'
              : 'border-l-mint-signal';

            const badgeClass = isCritical
              ? 'bg-coral-signal/15 text-coral-signal border-coral-signal/35'
              : isWarn
              ? 'bg-amber-signal/15 text-amber-signal border-amber-signal/35'
              : 'bg-mint-signal/15 text-mint-signal border-mint-signal/35';

            return (
              <article
                key={evt.event_id || idx}
                className={`p-3 rounded-lg bg-elevated/70 border border-hairline border-l-2 ${accentBorder}`}
              >
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`px-1.5 py-0.5 rounded border font-mono text-[11px] font-medium shrink-0 ${badgeClass}`}
                    >
                      {evt.mitre_ttp?.id || 'EVENT'}
                    </span>
                    <span className="text-xs font-semibold text-ink truncate">
                      {evt.mitre_ttp?.name || evt.category}
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-ink-muted tabular-nums shrink-0">
                    {formatEventTime(evt.timestamp)}
                  </span>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-secondary mb-2">
                  <span>
                    Target{' '}
                    <button
                      type="button"
                      onClick={() => onSelectNodeId(evt.target_node)}
                      className="font-mono font-medium text-amber-signal hover:underline cursor-pointer"
                    >
                      {evt.target_node}
                    </button>
                  </span>
                  <span className="font-mono text-ink-muted">
                    from <span className="text-ink">{evt.source_ip}</span>
                  </span>
                </div>

                {evt.mitre_ttp?.payload_snippet && (
                  <pre className="p-2 rounded bg-void border border-hairline font-mono text-[11px] text-mint-signal overflow-x-auto custom-scrollbar whitespace-pre-wrap break-all mb-2">
                    {evt.mitre_ttp.payload_snippet}
                  </pre>
                )}

                {evt.rl_decision && (
                  <div className="pt-2 border-t border-hairline/70 flex items-start justify-between gap-2 text-xs">
                    <span className="text-ink-secondary leading-snug">
                      <span className="text-iris-signal font-medium">Defense: </span>
                      {evt.rl_decision.mutation_summary}
                    </span>
                    <span className="font-mono text-[11px] text-ink-muted tabular-nums shrink-0">
                      Q {evt.rl_decision.q_value.toFixed(1)}
                    </span>
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>
    </div>
  );
};
