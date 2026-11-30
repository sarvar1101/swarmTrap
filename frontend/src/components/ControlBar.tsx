import React, { useState } from 'react';
import { AttackScenario } from '../types/swarm';
import {
  Zap,
  Flame,
  Crosshair,
  RotateCcw,
  Sliders,
  Box,
  Layers,
} from 'lucide-react';

interface ControlBarProps {
  is3D: boolean;
  onToggle3D: (next3D: boolean) => void;
  onLaunchAttack: (scenario: AttackScenario) => void;
  onResetSwarm: () => void;
  onSetDecayRate: (rate: number) => void;
  isConnected: boolean;
  activeAttack: AttackScenario | null;
}

export const ControlBar: React.FC<ControlBarProps> = ({
  is3D,
  onToggle3D,
  onLaunchAttack,
  onResetSwarm,
  onSetDecayRate,
  isConnected,
  activeAttack,
}) => {
  const [decayRate, setDecayRate] = useState<number>(0.05);

  const handleDecayChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const val = parseFloat(e.target.value);
    setDecayRate(val);
    onSetDecayRate(val);
  };

  return (
    <header className="min-h-[52px] bg-surface border-b border-hairline px-4 py-2 flex flex-wrap items-center justify-between gap-3 z-30 shrink-0">
      {/* Brand & live link */}
      <div className="flex items-center gap-3">
        <div className="flex items-center gap-2.5">
          <svg
            width="26"
            height="26"
            viewBox="0 0 28 28"
            fill="none"
            aria-hidden="true"
            className="shrink-0"
          >
            <path
              d="M14 2L24.4 8V20L14 26L3.6 20V8L14 2Z"
              fill="#1E242E"
              stroke="#E8A838"
              strokeWidth="1.8"
            />
            <path
              d="M14 7.5L19.6 10.75V17.25L14 20.5L8.4 17.25V10.75L14 7.5Z"
              fill="#E8A838"
              fillOpacity="0.22"
              stroke="#E8A838"
              strokeWidth="1.4"
            />
            <circle cx="14" cy="14" r="2.3" fill="#E8A838" />
          </svg>
          <div>
            <div className="text-sm font-semibold tracking-tight text-ink leading-none">
              SwarmTrap
            </div>
            <div className="text-[11px] text-ink-muted leading-none mt-1">
              Moving-target honeynet
            </div>
          </div>
        </div>

        <div className="h-5 w-px bg-hairline hidden sm:block" />

        <div
          className={`flex items-center gap-1.5 px-2.5 py-1 rounded-full border text-xs font-medium ${
            isConnected
              ? 'bg-mint-signal/10 border-mint-signal/30 text-mint-signal'
              : 'bg-coral-signal/10 border-coral-signal/30 text-coral-signal'
          }`}
        >
          <span
            className={`w-2 h-2 rounded-full ${
              isConnected ? 'bg-mint-signal' : 'bg-coral-signal'
            }`}
          />
          <span>{isConnected ? 'Live' : 'Reconnecting'}</span>
        </div>
      </div>

      {/* Attack Scenario Triggers */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => onLaunchAttack('NMAP_SYN_STORM')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-xs font-medium transition-colors cursor-pointer ${
            activeAttack === 'NMAP_SYN_STORM'
              ? 'bg-amber-signal/20 border-amber-signal text-ink'
              : 'bg-elevated hover:bg-hairline/70 border-hairline text-ink'
          }`}
        >
          <Zap className="w-3.5 h-3.5 text-amber-signal" />
          <span>Run SYN storm</span>
        </button>

        <button
          type="button"
          onClick={() => onLaunchAttack('CVE_EXPLOIT_CHAIN')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-xs font-medium transition-colors cursor-pointer ${
            activeAttack === 'CVE_EXPLOIT_CHAIN'
              ? 'bg-amber-signal/20 border-amber-signal text-ink'
              : 'bg-elevated hover:bg-hairline/70 border-hairline text-ink'
          }`}
        >
          <Flame className="w-3.5 h-3.5 text-amber-signal" />
          <span>Run RCE chain</span>
        </button>

        <button
          type="button"
          onClick={() => onLaunchAttack('APT_LATERAL_MOVEMENT')}
          className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-xs font-medium transition-colors cursor-pointer ${
            activeAttack === 'APT_LATERAL_MOVEMENT'
              ? 'bg-coral-signal/25 border-coral-signal text-ink'
              : 'bg-coral-signal/10 hover:bg-coral-signal/20 border-coral-signal/40 text-ink'
          }`}
        >
          <Crosshair className="w-3.5 h-3.5 text-coral-signal" />
          <span>Run APT pivot</span>
        </button>
      </div>

      {/* Right Controls: Decay, 2D/3D, Reset */}
      <div className="flex items-center gap-2.5">
        <label className="hidden lg:flex items-center gap-2 px-2.5 py-1 rounded-md bg-elevated border border-hairline text-xs text-ink-secondary">
          <Sliders className="w-3.5 h-3.5 text-ink-muted" />
          <span className="tabular-nums">Decay {decayRate.toFixed(2)}</span>
          <input
            type="range"
            min="0.01"
            max="0.20"
            step="0.01"
            value={decayRate}
            onChange={handleDecayChange}
            aria-label="Pheromone decay rate"
            className="w-20 h-1.5 bg-void rounded-full appearance-none cursor-pointer accent-amber-signal"
          />
        </label>

        {/* Segmented 2D / 3D Switch */}
        <div
          className="flex items-center p-0.5 rounded-md bg-void border border-hairline"
          role="group"
          aria-label="Graph projection mode"
        >
          <button
            type="button"
            onClick={() => onToggle3D(false)}
            className={`flex items-center gap-1 px-2.5 py-1 rounded text-xs font-medium transition-colors ${
              !is3D
                ? 'bg-elevated text-ink shadow-sm'
                : 'text-ink-muted hover:text-ink'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>2D</span>
          </button>
          <button
            type="button"
            onClick={() => onToggle3D(true)}
            className={`flex items-center gap-1 px-2.5 py-1 rounded text-xs font-medium transition-colors ${
              is3D
                ? 'bg-elevated text-ink shadow-sm'
                : 'text-ink-muted hover:text-ink'
            }`}
          >
            <Box className="w-3.5 h-3.5" />
            <span>3D</span>
          </button>
        </div>

        <button
          type="button"
          onClick={onResetSwarm}
          className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-elevated hover:bg-coral-signal/15 border border-hairline hover:border-coral-signal/40 text-ink-secondary hover:text-coral-signal text-xs font-medium transition-colors cursor-pointer"
          title="Reset mesh and clear telemetry"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span className="hidden sm:inline">Reset mesh</span>
        </button>
      </div>
    </header>
  );
};
