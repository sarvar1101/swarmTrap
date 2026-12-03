import React, { useState, useMemo } from 'react';
import { useSwarmSocket } from './hooks/useSwarmSocket';
import { ControlBar } from './components/ControlBar';
import { SwarmGraph } from './components/SwarmGraph';
import { TelemetryFeed } from './components/TelemetryFeed';
import { RlBrainPanel } from './components/RlBrainPanel';
import { NodeInspector } from './components/NodeInspector';
import { SwarmNode } from './types/swarm';
import { CheckCircle2, KeyRound, X } from 'lucide-react';

type WorkbenchTab = 'telemetry' | 'policy' | 'inspector';

const MITRE_STAGES = [
  { id: 'T1595.001', label: 'Reconnaissance', detail: 'T1595 SYN sweep' },
  { id: 'T1190', label: 'Initial access', detail: 'T1190 Path traversal' },
  { id: 'T1552.001', label: 'Credential harvest', detail: 'T1552 Secret probe' },
  { id: 'T1021.004', label: 'Lateral movement', detail: 'T1021 SSH pivot' },
];

export const App: React.FC = () => {
  const {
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
  } = useSwarmSocket();

  const [is3D, setIs3D] = useState<boolean>(false);
  const [selectedNode, setSelectedNode] = useState<SwarmNode | null>(null);
  const [activeTab, setActiveTab] = useState<WorkbenchTab>('telemetry');
  const [tokenInput, setTokenInput] = useState<string>('');

  const activeSelectedNode = useMemo(() => {
    if (!selectedNode) return null;
    return stateSync.nodes.find((n) => n.id === selectedNode.id) || selectedNode;
  }, [selectedNode, stateSync.nodes]);

  const capturedTtpIds = useMemo(() => {
    return new Set(events.map((e) => e.mitre_ttp?.id).filter(Boolean));
  }, [events]);

  const handleSelectNode = (node: SwarmNode | null) => {
    setSelectedNode(node);
    if (node) {
      setActiveTab('inspector');
    }
  };

  const handleSelectNodeId = (nodeId: string) => {
    const found = stateSync.nodes.find((n) => n.id === nodeId);
    if (found) {
      handleSelectNode(found);
    }
  };

  const handleTokenSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (tokenInput.trim()) {
      submitApiToken(tokenInput);
      setTokenInput('');
    }
  };

  return (
    <div className="h-screen w-screen overflow-hidden flex flex-col bg-void text-ink">
      <ControlBar
        is3D={is3D}
        onToggle3D={setIs3D}
        onLaunchAttack={launchAttack}
        onResetSwarm={resetSwarm}
        decayRate={pheromoneDecayRate}
        onSetDecayRate={setPheromoneDecay}
        isConnected={isConnected}
        activeAttack={activeAttack}
      />

      {/* API Token prompt or server error banner */}
      {(needsToken || authError) && (
        <div className="bg-elevated border-b border-hairline px-4 py-2 flex flex-wrap items-center justify-between gap-3 text-xs shrink-0">
          <div className="flex items-center gap-2 text-ink">
            <KeyRound className="w-4 h-4 text-amber-signal shrink-0" />
            <span>
              {authError
                ? authError
                : 'Enter the server SWARMTRAP_API_TOKEN to connect to the telemetry stream and run simulations.'}
            </span>
          </div>

          <div className="flex items-center gap-2">
            {needsToken && (
              <form onSubmit={handleTokenSubmit} className="flex items-center gap-2">
                <input
                  type="password"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="API token"
                  aria-label="SwarmTrap API token"
                  className="px-2.5 py-1 rounded bg-void border border-hairline text-xs text-ink font-mono w-48 focus:border-amber-signal outline-none"
                />
                <button
                  type="submit"
                  className="px-3 py-1 rounded bg-amber-signal text-void font-semibold text-xs hover:bg-amber-signal/90 transition-colors cursor-pointer"
                >
                  Connect
                </button>
              </form>
            )}
            {authError && !needsToken && (
              <button
                type="button"
                onClick={dismissError}
                className="p-1 rounded hover:bg-void text-ink-muted hover:text-ink"
                aria-label="Dismiss error"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      )}

      <div className="flex-1 flex flex-col lg:flex-row min-h-0 overflow-hidden">
        {/* Primary Canvas & Bottom Kill-Chain Strip */}
        <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
          <main className="flex-1 min-h-0 relative overflow-hidden">
            <SwarmGraph
              nodes={stateSync.nodes}
              links={stateSync.links}
              topologyVersion={topologyVersion}
              stateTimestamp={stateSync.timestamp}
              is3D={is3D}
              onNodeSelect={handleSelectNode}
              selectedNode={activeSelectedNode}
            />
          </main>

          {/* Kill-chain progression bar */}
          <section
            aria-label="MITRE ATT&CK progression"
            className="bg-surface border-t border-hairline px-4 py-2.5 grid grid-cols-2 sm:grid-cols-4 gap-2 shrink-0"
          >
            {MITRE_STAGES.map((stage) => {
              const captured = capturedTtpIds.has(stage.id);
              return (
                <div
                  key={stage.id}
                  className={`px-3 py-1.5 rounded-md border flex items-center justify-between gap-2 ${
                    captured
                      ? 'bg-coral-signal/10 border-coral-signal/45 text-ink'
                      : 'bg-void/60 border-hairline text-ink-muted'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-medium truncate flex items-center gap-1.5">
                      {captured && (
                        <CheckCircle2 className="w-3.5 h-3.5 text-coral-signal shrink-0" />
                      )}
                      <span className="truncate">{stage.label}</span>
                    </div>
                    <div className="text-[11px] text-ink-muted font-mono truncate">
                      {stage.detail}
                    </div>
                  </div>
                  <span
                    className={`text-[11px] font-medium shrink-0 ${
                      captured ? 'text-coral-signal' : 'text-ink-muted'
                    }`}
                  >
                    {captured ? 'Observed' : 'Idle'}
                  </span>
                </div>
              );
            })}
          </section>
        </div>

        {/* Right Workbench Panel */}
        <aside className="w-full lg:w-[400px] xl:w-[420px] h-[44vh] lg:h-full shrink-0 border-t lg:border-t-0 lg:border-l border-hairline bg-surface flex flex-col min-h-0">
          {/* Live Metrics Strip */}
          <div className="grid grid-cols-4 border-b border-hairline bg-void/40 shrink-0 divide-x divide-hairline">
            <div className="px-3 py-2.5">
              <div className="text-[11px] text-ink-muted">Dwell time</div>
              <div className="text-sm font-semibold font-mono text-amber-signal tabular-nums mt-0.5">
                {stateSync.metrics.attacker_dwell_time_sec.toFixed(1)}s
              </div>
            </div>
            <div className="px-3 py-2.5">
              <div className="text-[11px] text-ink-muted">Mutations</div>
              <div className="text-sm font-semibold font-mono text-ink tabular-nums mt-0.5">
                {stateSync.metrics.mutations_executed}
              </div>
            </div>
            <div className="px-3 py-2.5">
              <div className="text-[11px] text-ink-muted">Bubbles</div>
              <div className="text-sm font-semibold font-mono text-iris-signal tabular-nums mt-0.5">
                {stateSync.metrics.isolated_bubbles}
              </div>
            </div>
            <div className="px-3 py-2.5">
              <div className="text-[11px] text-ink-muted">TTPs</div>
              <div className="text-sm font-semibold font-mono text-coral-signal tabular-nums mt-0.5">
                {stateSync.metrics.captured_ttps_count}
              </div>
            </div>
          </div>

          {/* Workbench Tabs */}
          <nav
            aria-label="Workbench sections"
            className="flex items-center border-b border-hairline px-2 pt-2 gap-1 shrink-0 bg-surface"
          >
            <button
              type="button"
              onClick={() => setActiveTab('telemetry')}
              className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors ${
                activeTab === 'telemetry'
                  ? 'border-amber-signal text-ink'
                  : 'border-transparent text-ink-muted hover:text-ink'
              }`}
            >
              Telemetry ({events.length})
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('policy')}
              className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors ${
                activeTab === 'policy'
                  ? 'border-amber-signal text-ink'
                  : 'border-transparent text-ink-muted hover:text-ink'
              }`}
            >
              RL policy
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('inspector')}
              className={`px-3 py-2 text-xs font-medium border-b-2 transition-colors flex items-center gap-1.5 ${
                activeTab === 'inspector'
                  ? 'border-amber-signal text-ink'
                  : 'border-transparent text-ink-muted hover:text-ink'
              }`}
            >
              <span>Inspector</span>
              {activeSelectedNode && (
                <span className="px-1.5 py-0.2 rounded bg-elevated font-mono text-[11px] text-amber-signal">
                  {activeSelectedNode.id}
                </span>
              )}
            </button>
          </nav>

          {/* Active Workbench Content */}
          <div className="flex-1 min-h-0 overflow-hidden">
            {activeTab === 'telemetry' && (
              <TelemetryFeed
                events={events}
                onSelectNodeId={handleSelectNodeId}
                onClearEvents={clearEvents}
              />
            )}
            {activeTab === 'policy' && <RlBrainPanel qTable={qTable} />}
            {activeTab === 'inspector' && (
              <NodeInspector
                node={activeSelectedNode}
                allNodes={stateSync.nodes}
                links={stateSync.links}
                onSelectNode={handleSelectNode}
                onSimulateBite={manualBite}
              />
            )}
          </div>
        </aside>
      </div>
    </div>
  );
};

export default App;
