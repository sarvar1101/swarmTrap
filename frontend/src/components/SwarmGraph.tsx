import React, { Suspense, useRef, useEffect, useState, useMemo, useCallback } from 'react';
import { SwarmNode, SwarmLink, NodeStatus } from '../types/swarm';
import { Maximize2, ZoomIn, ZoomOut } from 'lucide-react';

const ForceGraph3DView = React.lazy(() => import('./ForceGraph3DView'));

interface SwarmGraphProps {
  nodes: SwarmNode[];
  links: SwarmLink[];
  topologyVersion: number;
  stateTimestamp: number;
  is3D: boolean;
  onNodeSelect: (node: SwarmNode | null) => void;
  selectedNode: SwarmNode | null;
}

const STATUS_META: Record<NodeStatus, { color: string; label: string }> = {
  NORMAL: { color: '#38C69D', label: 'Healthy' },
  PROBED: { color: '#E8A838', label: 'Probed' },
  COMPROMISED: { color: '#EF5B5B', label: 'Compromised' },
  MUTATING: { color: '#E8A838', label: 'Mutating IP' },
  BUBBLE_DECOY: { color: '#9F7AEA', label: 'Decoy' },
};

const CLUSTER_ZONES = [
  { id: 'DMZ', title: 'DMZ Perimeter', subtitle: 'Ingress & edge sensors', xCenter: -230 },
  { id: 'APP_TIER', title: 'App Tier', subtitle: 'Service mesh', xCenter: 0 },
  { id: 'CROWN_JEWEL', title: 'Crown Jewel', subtitle: 'Core vaults', xCenter: 230 },
] as const;

function drawHexagon(ctx: CanvasRenderingContext2D, cx: number, cy: number, r: number) {
  ctx.beginPath();
  for (let i = 0; i < 6; i++) {
    const angle = (Math.PI / 3) * i - Math.PI / 6;
    const x = cx + r * Math.cos(angle);
    const y = cy + r * Math.sin(angle);
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.closePath();
}

export const SwarmGraph: React.FC<SwarmGraphProps> = ({
  nodes,
  links,
  topologyVersion,
  stateTimestamp,
  is3D,
  onNodeSelect,
  selectedNode,
}) => {
  const containerRef = useRef<HTMLDivElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const [fit3DSignal, setFit3DSignal] = useState(0);
  const [dimensions, setDimensions] = useState({ width: 800, height: 600 });
  const [hoveredNode, setHoveredNode] = useState<{
    node: SwarmNode;
    screenX: number;
    screenY: number;
  } | null>(null);

  // Camera & interaction refs for zero-lag 2D canvas rendering
  const cameraRef = useRef({ x: 0, y: 0, zoom: 1.05 });
  const dragRef = useRef<{
    mode: 'none' | 'pan' | 'node';
    node: SwarmNode | null;
    startX: number;
    startY: number;
    camStartX: number;
    camStartY: number;
    moved: boolean;
  }>({
    mode: 'none',
    node: null,
    startX: 0,
    startY: 0,
    camStartX: 0,
    camStartY: 0,
    moved: false,
  });
  const hoveredIdRef = useRef<string | null>(null);
  const selectedIdRef = useRef<string | null>(null);
  selectedIdRef.current = selectedNode?.id ?? null;

  // Latest data refs so canvas animation loop never tears down on telemetry ticks
  const nodesRef = useRef<SwarmNode[]>(nodes);
  const linksRef = useRef<SwarmLink[]>(links);
  nodesRef.current = nodes;
  linksRef.current = links;

  const needsRedrawRef = useRef<boolean>(true);
  const reducedMotionRef = useRef<boolean>(false);

  useEffect(() => {
    reducedMotionRef.current = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }, []);

  // Trigger redraw whenever telemetry ticks or selection changes
  useEffect(() => {
    needsRedrawRef.current = true;
  }, [stateTimestamp, topologyVersion, selectedNode, dimensions]);

  // Observe container size
  useEffect(() => {
    if (!containerRef.current) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const { width, height } = entry.contentRect;
        if (width > 0 && height > 0) {
          setDimensions({ width: Math.floor(width), height: Math.floor(height) });
        }
      }
    });
    observer.observe(containerRef.current);
    return () => observer.disconnect();
  }, []);

  const fitMeshToViewport = useCallback(() => {
    if (is3D) {
      setFit3DSignal((n) => n + 1);
      return;
    }
    const { width, height } = dimensions;
    const targetSpanX = 760;
    const targetSpanY = 440;
    const zoom = Math.max(
      0.55,
      Math.min(1.55, Math.min(width / targetSpanX, height / targetSpanY))
    );
    cameraRef.current = { x: 0, y: 12, zoom };
    needsRedrawRef.current = true;
  }, [dimensions, is3D]);

  // Fit on initial mount or dimension changes if not manually moved
  const hasFittedOnceRef = useRef(false);
  useEffect(() => {
    if (!hasFittedOnceRef.current && dimensions.width > 100 && nodes.length > 0) {
      hasFittedOnceRef.current = true;
      fitMeshToViewport();
    }
  }, [dimensions, nodes.length, fitMeshToViewport]);

  // 2D Canvas Render Loop (sleeps at 0% CPU when idle, animates smoothly when active)
  useEffect(() => {
    if (is3D) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;

    const render = (now: number) => {
      const currentNodes = nodesRef.current;
      const currentLinks = linksRef.current;
      const hasActiveTraffic =
        !reducedMotionRef.current &&
        (currentNodes.some((n) => n.pheromone > 0.05 || n.status !== 'NORMAL') ||
          currentLinks.some((l) => l.traffic_intensity > 0.45 || l.type === 'BUBBLE_LINK'));

      if (needsRedrawRef.current || hasActiveTraffic) {
        needsRedrawRef.current = false;

        const dpr = window.devicePixelRatio || 1;
        const { width, height } = dimensions;
        if (canvas.width !== width * dpr || canvas.height !== height * dpr) {
          canvas.width = width * dpr;
          canvas.height = height * dpr;
        }

        ctx.save();
        ctx.scale(dpr, dpr);

        // Background
        ctx.fillStyle = '#0D1015';
        ctx.fillRect(0, 0, width, height);

        const cam = cameraRef.current;
        ctx.translate(width / 2 + cam.x, height / 2 + cam.y);
        ctx.scale(cam.zoom, cam.zoom);

        // 1. Subtle tier zone backdrops & dividers
        const zoneWidth = 200;
        const zoneTop = -195;
        const zoneHeight = 380;

        for (const zone of CLUSTER_ZONES) {
          ctx.fillStyle = 'rgba(20, 25, 33, 0.55)';
          ctx.strokeStyle = '#1E2633';
          ctx.lineWidth = 1 / cam.zoom;
          ctx.beginPath();
          ctx.roundRect(zone.xCenter - zoneWidth / 2, zoneTop, zoneWidth, zoneHeight, 12);
          ctx.fill();
          ctx.stroke();

          ctx.fillStyle = '#E6EDF3';
          ctx.font = '600 12px "IBM Plex Sans", sans-serif';
          ctx.textAlign = 'center';
          ctx.fillText(zone.title, zone.xCenter, zoneTop - 22);

          ctx.fillStyle = '#728094';
          ctx.font = '400 10.5px "IBM Plex Sans", sans-serif';
          ctx.fillText(zone.subtitle, zone.xCenter, zoneTop - 8);
        }

        // Build fast lookup map
        const nodeById = new Map<string, SwarmNode>();
        for (const n of currentNodes) {
          nodeById.set(n.id, n);
        }

        const focusId = hoveredIdRef.current || selectedIdRef.current;
        const connectedToFocus = new Set<string>();
        if (focusId) {
          connectedToFocus.add(focusId);
          for (const l of currentLinks) {
            const srcId = typeof l.source === 'object' ? l.source.id : l.source;
            const tgtId = typeof l.target === 'object' ? l.target.id : l.target;
            if (srcId === focusId) connectedToFocus.add(tgtId);
            if (tgtId === focusId) connectedToFocus.add(srcId);
          }
        }

        // 2. Deception Bubble Quarantine Rings around compromised hosts
        for (const n of currentNodes) {
          if (n.in_bubble && !n.id.startsWith('decoy') && n.x !== undefined && n.y !== undefined) {
            ctx.save();
            ctx.beginPath();
            ctx.arc(n.x, n.y, 48, 0, Math.PI * 2);
            ctx.fillStyle = 'rgba(159, 122, 234, 0.08)';
            ctx.fill();
            ctx.setLineDash([4, 4]);
            ctx.strokeStyle = 'rgba(159, 122, 234, 0.55)';
            ctx.lineWidth = 1.25 / cam.zoom;
            ctx.stroke();
            ctx.restore();
          }
        }

        // 3. Draw Mesh Links
        const t = now * 0.0012;
        for (const link of currentLinks) {
          const srcId = typeof link.source === 'object' ? link.source.id : link.source;
          const tgtId = typeof link.target === 'object' ? link.target.id : link.target;
          const src = nodeById.get(srcId);
          const tgt = nodeById.get(tgtId);
          if (!src || !tgt || src.x === undefined || src.y === undefined || tgt.x === undefined || tgt.y === undefined) {
            continue;
          }

          const isBubble = link.type === 'BUBBLE_LINK';
          const isFocusLink = focusId ? srcId === focusId || tgtId === focusId : false;
          const dimmed = focusId && !isFocusLink;

          ctx.beginPath();
          ctx.moveTo(src.x, src.y);
          ctx.lineTo(tgt.x, tgt.y);

          if (isBubble) {
            ctx.strokeStyle = dimmed ? 'rgba(159, 122, 234, 0.25)' : 'rgba(159, 122, 234, 0.72)';
            ctx.lineWidth = (isFocusLink ? 2.2 : 1.5) / cam.zoom;
          } else if (isFocusLink) {
            ctx.strokeStyle = 'rgba(232, 168, 56, 0.78)';
            ctx.lineWidth = 1.75 / cam.zoom;
          } else if (link.traffic_intensity > 0.45) {
            ctx.strokeStyle = dimmed ? 'rgba(232, 168, 56, 0.14)' : 'rgba(232, 168, 56, 0.5)';
            ctx.lineWidth = 1.4 / cam.zoom;
          } else {
            ctx.strokeStyle = dimmed ? 'rgba(38, 48, 62, 0.35)' : 'rgba(46, 59, 77, 0.72)';
            ctx.lineWidth = 0.9 / cam.zoom;
          }
          ctx.stroke();

          // Subtle directional packet pulse on active links
          if (!reducedMotionRef.current && (isBubble || link.traffic_intensity > 0.45) && !dimmed) {
            const phase = ((t + (srcId.charCodeAt(srcId.length - 1) * 0.17)) % 1 + 1) % 1;
            const px = src.x + (tgt.x - src.x) * phase;
            const py = src.y + (tgt.y - src.y) * phase;
            ctx.beginPath();
            ctx.arc(px, py, 2.2 / cam.zoom, 0, Math.PI * 2);
            ctx.fillStyle = isBubble ? '#9F7AEA' : '#E8A838';
            ctx.fill();
          }
        }

        // 4. Draw Nodes
        for (const node of currentNodes) {
          if (node.x === undefined || node.y === undefined) continue;
          const isSelected = node.id === selectedIdRef.current;
          const isHovered = node.id === hoveredIdRef.current;
          const isConnected = connectedToFocus.has(node.id);
          const dimmed = focusId && !isConnected;

          const meta = STATUS_META[node.status] || STATUS_META.NORMAL;
          const isCompromised = node.status === 'COMPROMISED';
          const isDecoy = node.status === 'BUBBLE_DECOY';
          const baseR = isCompromised ? 12 : isDecoy ? 8.5 : 10;

          ctx.save();
          if (dimmed) ctx.globalAlpha = 0.32;

          // Pheromone amber aura
          if (node.pheromone > 0.05) {
            const pulse = reducedMotionRef.current ? 0 : Math.sin(now * 0.005 + node.x) * 2;
            const haloR = baseR + 5 + node.pheromone * 10 + pulse;
            ctx.beginPath();
            ctx.arc(node.x, node.y, haloR, 0, Math.PI * 2);
            ctx.fillStyle = isCompromised
              ? `rgba(239, 91, 91, ${0.14 + node.pheromone * 0.16})`
              : isDecoy
              ? `rgba(159, 122, 234, ${0.14 + node.pheromone * 0.14})`
              : `rgba(232, 168, 56, ${0.1 + node.pheromone * 0.18})`;
            ctx.fill();
          }

          // Selection / Hover ring
          if (isSelected || isHovered) {
            drawHexagon(ctx, node.x, node.y, baseR + 4.5);
            ctx.strokeStyle = isSelected ? '#E6EDF3' : '#E8A838';
            ctx.lineWidth = 1.6 / cam.zoom;
            ctx.stroke();
          }

          // Node body (hexagonal honeycomb cell for real nodes, diamond/circle for decoys)
          if (isDecoy) {
            ctx.beginPath();
            ctx.arc(node.x, node.y, baseR, 0, Math.PI * 2);
            ctx.fillStyle = '#1B1629';
            ctx.fill();
            ctx.strokeStyle = meta.color;
            ctx.lineWidth = 1.8 / cam.zoom;
            ctx.stroke();
          } else {
            drawHexagon(ctx, node.x, node.y, baseR);
            ctx.fillStyle =
              node.status === 'NORMAL'
                ? '#132623'
                : node.status === 'COMPROMISED'
                ? '#2B1519'
                : '#272014';
            ctx.fill();
            ctx.strokeStyle = meta.color;
            ctx.lineWidth = (isCompromised ? 2.2 : 1.7) / cam.zoom;
            ctx.stroke();

            // Inner status core dot
            ctx.beginPath();
            ctx.arc(node.x, node.y, 3.2, 0, Math.PI * 2);
            ctx.fillStyle = meta.color;
            ctx.fill();
          }

          // Crisp readable node label (decoys only show label on hover/selection/deep zoom to avoid cocoon overlap)
          const showLabel = isDecoy
            ? isSelected || isHovered || cam.zoom >= 1.45
            : cam.zoom >= 0.75 || isSelected || isHovered || isCompromised;
          if (showLabel) {
            ctx.fillStyle = isSelected || isHovered ? '#E6EDF3' : '#A3B1C2';
            ctx.font = `${isSelected ? '600' : '500'} 10px "IBM Plex Mono", monospace`;
            ctx.textAlign = 'center';
            ctx.textBaseline = 'top';
            ctx.fillText(node.id, node.x, node.y + baseR + 4);
          }

          ctx.restore();
        }

        ctx.restore();
      }

      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);
    return () => cancelAnimationFrame(rafId);
  }, [is3D, dimensions]);

  // Coordinate conversions for 2D interaction
  const screenToWorld = useCallback(
    (clientX: number, clientY: number) => {
      const rect = canvasRef.current?.getBoundingClientRect();
      if (!rect) return { wx: 0, wy: 0, sx: 0, sy: 0 };
      const sx = clientX - rect.left;
      const sy = clientY - rect.top;
      const cam = cameraRef.current;
      const wx = (sx - dimensions.width / 2 - cam.x) / cam.zoom;
      const wy = (sy - dimensions.height / 2 - cam.y) / cam.zoom;
      return { wx, wy, sx, sy };
    },
    [dimensions]
  );

  const findNodeAt = useCallback((wx: number, wy: number): SwarmNode | null => {
    const currentNodes = nodesRef.current;
    // Search reverse so top-drawn nodes win
    for (let i = currentNodes.length - 1; i >= 0; i--) {
      const n = currentNodes[i];
      if (n.x === undefined || n.y === undefined) continue;
      const dx = wx - n.x;
      const dy = wy - n.y;
      const hitRadius = n.status === 'COMPROMISED' ? 16 : 14;
      if (dx * dx + dy * dy <= hitRadius * hitRadius) {
        return n;
      }
    }
    return null;
  }, []);

  const handlePointerDown = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const { wx, wy } = screenToWorld(e.clientX, e.clientY);
    const hit = findNodeAt(wx, wy);
    e.currentTarget.setPointerCapture(e.pointerId);

    dragRef.current = {
      mode: hit ? 'node' : 'pan',
      node: hit,
      startX: e.clientX,
      startY: e.clientY,
      camStartX: cameraRef.current.x,
      camStartY: cameraRef.current.y,
      moved: false,
    };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    const { wx, wy, sx, sy } = screenToWorld(e.clientX, e.clientY);

    if (drag.mode === 'pan') {
      const dx = e.clientX - drag.startX;
      const dy = e.clientY - drag.startY;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) drag.moved = true;
      cameraRef.current.x = drag.camStartX + dx;
      cameraRef.current.y = drag.camStartY + dy;
      needsRedrawRef.current = true;
      return;
    }

    if (drag.mode === 'node' && drag.node) {
      const dx = e.clientX - drag.startX;
      const dy = e.clientY - drag.startY;
      if (Math.abs(dx) > 3 || Math.abs(dy) > 3) drag.moved = true;
      drag.node.x = wx;
      drag.node.y = wy;
      needsRedrawRef.current = true;
      return;
    }

    // Hover hit test
    const hit = findNodeAt(wx, wy);
    const nextHoverId = hit?.id ?? null;
    if (nextHoverId !== hoveredIdRef.current) {
      hoveredIdRef.current = nextHoverId;
      needsRedrawRef.current = true;
    }
    if (hit) {
      setHoveredNode({ node: hit, screenX: sx, screenY: sy });
    } else if (hoveredNode) {
      setHoveredNode(null);
    }
  };

  const handlePointerUp = (e: React.PointerEvent<HTMLCanvasElement>) => {
    const drag = dragRef.current;
    if (!drag.moved) {
      if (drag.node) {
        onNodeSelect(drag.node);
      } else {
        onNodeSelect(null);
      }
    }
    dragRef.current.mode = 'none';
    dragRef.current.node = null;
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
  };

  const handleWheel = (e: React.WheelEvent<HTMLCanvasElement>) => {
    e.preventDefault();
    const { sx, sy } = screenToWorld(e.clientX, e.clientY);
    const cam = cameraRef.current;
    const factor = e.deltaY < 0 ? 1.1 : 0.91;
    const nextZoom = Math.max(0.45, Math.min(2.6, cam.zoom * factor));

    // Zoom around pointer
    const scaleRatio = nextZoom / cam.zoom;
    cam.x = sx - dimensions.width / 2 - (sx - dimensions.width / 2 - cam.x) * scaleRatio;
    cam.y = sy - dimensions.height / 2 - (sy - dimensions.height / 2 - cam.y) * scaleRatio;
    cam.zoom = nextZoom;
    needsRedrawRef.current = true;
  };

  const adjustZoom = (factor: number) => {
    if (is3D) return;
    const cam = cameraRef.current;
    cam.zoom = Math.max(0.45, Math.min(2.6, cam.zoom * factor));
    needsRedrawRef.current = true;
  };

  // Stable graphData for 3D mode (only updates when topology structure changes!)
  const graphData3D = useMemo(() => {
    void topologyVersion;
    return { nodes, links };
  }, [topologyVersion]); // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div ref={containerRef} className="w-full h-full relative overflow-hidden bg-void">
      {is3D ? (
        <Suspense
          fallback={
            <div className="w-full h-full flex items-center justify-center text-xs text-ink-muted">
              Loading 3D mesh renderer...
            </div>
          }
        >
          <ForceGraph3DView
            width={dimensions.width}
            height={dimensions.height}
            graphData={graphData3D}
            stateTimestamp={stateTimestamp}
            onNodeSelect={onNodeSelect}
            fitSignal={fit3DSignal}
          />
        </Suspense>
      ) : (
        <canvas
          ref={canvasRef}
          className={`w-full h-full block ${hoveredNode ? 'cursor-pointer' : 'cursor-grab active:cursor-grabbing'}`}
          onPointerDown={handlePointerDown}
          onPointerMove={handlePointerMove}
          onPointerUp={handlePointerUp}
          onPointerLeave={() => {
            hoveredIdRef.current = null;
            setHoveredNode(null);
            needsRedrawRef.current = true;
          }}
          onWheel={handleWheel}
          onDoubleClick={fitMeshToViewport}
        />
      )}

      {/* Lightweight hover tooltip (2D) */}
      {!is3D && hoveredNode && (
        <div
          className="pointer-events-none absolute z-20 px-2.5 py-1.5 rounded-md bg-elevated/95 border border-hairline shadow-lg text-xs"
          style={{
            left: Math.min(dimensions.width - 190, hoveredNode.screenX + 14),
            top: Math.max(12, hoveredNode.screenY - 12),
          }}
        >
          <div className="flex items-center gap-2 font-mono font-medium text-ink">
            <span>{hoveredNode.node.id}</span>
            <span className="text-ink-muted">{hoveredNode.node.ip}</span>
          </div>
          <div className="flex items-center gap-2 mt-0.5 text-[11px] text-ink-secondary">
            <span
              className="w-2 h-2 rounded-full"
              style={{
                backgroundColor:
                  STATUS_META[hoveredNode.node.status]?.color || STATUS_META.NORMAL.color,
              }}
            />
            <span>{STATUS_META[hoveredNode.node.status]?.label || hoveredNode.node.status}</span>
            <span className="text-ink-muted tabular-nums">
              Pheromone {Math.round(hoveredNode.node.pheromone * 100)}%
            </span>
          </div>
        </div>
      )}

      {/* Non-overlapping bottom overlay: legend + viewport controls */}
      <div className="pointer-events-none absolute bottom-3 inset-x-3 z-10 flex items-end justify-between gap-2">
        <div className="pointer-events-auto flex flex-wrap items-center gap-x-3 gap-y-1 bg-surface/90 backdrop-blur-sm px-2.5 py-1.5 rounded-lg border border-hairline text-[11px] sm:text-xs text-ink-secondary">
          {(
            [
              ['NORMAL', 'Healthy'],
              ['PROBED', 'Probed'],
              ['COMPROMISED', 'Compromised'],
              ['BUBBLE_DECOY', 'Decoy'],
            ] as const
          ).map(([status, label]) => (
            <div key={status} className="flex items-center gap-1.5">
              <span
                className="w-2 h-2 sm:w-2.5 sm:h-2.5 rounded-full shrink-0"
                style={{ backgroundColor: STATUS_META[status].color }}
              />
              <span>{label}</span>
            </div>
          ))}
        </div>

        <div className="pointer-events-auto flex items-center gap-1 bg-surface/90 backdrop-blur-sm p-1 rounded-lg border border-hairline shrink-0">
          {!is3D && (
            <>
              <button
                type="button"
                onClick={() => adjustZoom(1.18)}
                className="p-1.5 rounded hover:bg-elevated text-ink-secondary hover:text-ink transition-colors"
                title="Zoom in"
                aria-label="Zoom in"
              >
                <ZoomIn className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => adjustZoom(0.85)}
                className="p-1.5 rounded hover:bg-elevated text-ink-secondary hover:text-ink transition-colors"
                title="Zoom out"
                aria-label="Zoom out"
              >
                <ZoomOut className="w-4 h-4" />
              </button>
            </>
          )}
          <button
            type="button"
            onClick={fitMeshToViewport}
            className="flex items-center gap-1.5 px-2 py-1.5 rounded hover:bg-elevated text-ink-secondary hover:text-ink text-xs font-medium transition-colors"
            title="Fit mesh to screen"
          >
            <Maximize2 className="w-3.5 h-3.5" />
            <span>Fit</span>
          </button>
        </div>
      </div>
    </div>
  );
};
