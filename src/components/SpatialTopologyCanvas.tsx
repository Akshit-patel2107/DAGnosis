import { useEffect, useMemo, useRef, useState } from 'react';
import { Minus, Plus, RotateCcw, X } from 'lucide-react';
import type { CausalEdge, CausalNode } from '../lib/types';

interface SpatialTopologyCanvasProps {
  nodes: CausalNode[];
  edges: CausalEdge[];
  decoyAlerts: string[];
  replayTimeMs: number | null;
  onSelectEvidence?: (evidenceId: string) => void;
}

interface PositionedNode {
  node: CausalNode;
  x: number;
  y: number;
  isRoot: boolean;
  isDecoy: boolean;
  eventMs: number;
  alertMs: number;
  lagS: number | null;
  primaryLabel: string;
  secondaryLabel: string;
}

function fmtUtcShort(ts: string | null): string {
  if (!ts) return '—';
  const m = ts.match(/T(\d{2}:\d{2}:\d{2})/);
  return m ? `${m[1]}Z` : ts;
}

function splitLabel(node: CausalNode): { primary: string; secondary: string } {
  const m = node.label.match(/^(.+?)\s*\((.+)\)$/);
  return {
    primary: m ? m[1] : node.label,
    secondary: m ? m[2] : node.node_type,
  };
}

const WORLD_W = 1000;
const WORLD_H = 580;

export function SpatialTopologyCanvas({
  nodes,
  edges,
  decoyAlerts,
  replayTimeMs,
  onSelectEvidence,
}: SpatialTopologyCanvasProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragStartRef = useRef<{ x: number; y: number; px: number; py: number } | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  useEffect(() => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    const root = nodes.find((n) => n.role === 'ROOT_CAUSE') ?? nodes[0] ?? null;
    setSelectedId(root?.node_id ?? null);
  }, [nodes]);

  const positioned = useMemo<PositionedNode[]>(() => {
    if (nodes.length === 0) return [];
    const rootNodes = nodes.filter((n) => n.role === 'ROOT_CAUSE');
    const roots = rootNodes.length > 0 ? rootNodes : [nodes[0]];
    const rootIds = new Set(roots.map((r) => r.node_id));
    const others = nodes.filter((n) => !rootIds.has(n.node_id));
    const cascading = others
      .filter((n) => n.role !== 'DECOY_ALERT')
      .sort((a, b) => a.temporal_rank - b.temporal_rank);
    const decoys = others.filter((n) => n.role === 'DECOY_ALERT');

    const toItem = (node: CausalNode, x: number, y: number): PositionedNode => {
      const evMs = node.event_time ? Date.parse(node.event_time) : NaN;
      const alMs = node.alert_time ? Date.parse(node.alert_time) : NaN;
      const { primary, secondary } = splitLabel(node);
      return {
        node,
        x,
        y,
        isRoot: rootIds.has(node.node_id),
        isDecoy: node.role === 'DECOY_ALERT',
        eventMs: evMs,
        alertMs: alMs,
        lagS: !Number.isNaN(evMs) && !Number.isNaN(alMs) ? Math.round((alMs - evMs) / 1000) : null,
        primaryLabel: primary,
        secondaryLabel: secondary,
      };
    };

    const result: PositionedNode[] = [];
    roots.forEach((r, idx) => {
      const span = Math.min(240, Math.max(110, (roots.length - 1) * 140));
      const y = roots.length === 1 ? 250 : 230 - span / 2 + (idx / Math.max(1, roots.length - 1)) * span;
      result.push(toItem(r, 195, Math.max(105, Math.min(395, y))));
    });

    cascading.forEach((n, idx) => {
      const cCount = cascading.length;
      const t = cCount === 1 ? 0.5 : idx / (cCount - 1);
      const x = cCount === 1 ? 610 : idx % 2 === 0 ? 545 : 705;
      const spanY = Math.min(285, Math.max(120, (cCount - 1) * 140));
      const y = 228 - spanY / 2 + t * spanY;
      result.push(toItem(n, Math.min(820, x), Math.max(105, Math.min(395, y))));
    });

    decoys.forEach((n, idx) => {
      result.push(toItem(n, Math.min(720, 220 + idx * 230), Math.max(465, 482 - Math.floor(idx / 2) * 68)));
    });

    return result;
  }, [nodes]);

  const posMap = useMemo(() => {
    const m = new Map<string, PositionedNode>();
    positioned.forEach((p) => m.set(p.node.node_id, p));
    return m;
  }, [positioned]);

  const selectedPos = selectedId ? posMap.get(selectedId) ?? null : null;

  const isNodeLit = (p: PositionedNode): boolean => {
    if (replayTimeMs === null) return true;
    if (Number.isNaN(p.eventMs)) return p.isRoot;
    return p.eventMs <= replayTimeMs;
  };

  const handlePointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    const target = e.target as HTMLElement;
    if (target.closest('button') || target.closest('[data-topology-node]')) return;
    setDragging(true);
    dragStartRef.current = { x: e.clientX, y: e.clientY, px: pan.x, py: pan.y };
  };

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (dragging && dragStartRef.current) {
      const dx = (e.clientX - dragStartRef.current.x) / zoom;
      const dy = (e.clientY - dragStartRef.current.y) / zoom;
      setPan({ x: dragStartRef.current.px + dx, y: dragStartRef.current.py + dy });
    }
  };

  const handlePointerUp = () => {
    setDragging(false);
    dragStartRef.current = null;
  };

  if (nodes.length === 0) {
    return (
      <div className="h-[520px] flex items-center justify-center">
        <span className="micro-label text-[#8A9099]">No dependency nodes discovered in bundle</span>
      </div>
    );
  }

  return (
    <div
      ref={containerRef}
      onPointerDown={handlePointerDown}
      onPointerMove={handlePointerMove}
      onPointerUp={handlePointerUp}
      onPointerLeave={handlePointerUp}
      className={`relative w-full h-[540px] sm:h-[580px] overflow-hidden select-none drafting-surface ${
        dragging ? 'cursor-grabbing' : 'cursor-grab'
      }`}
    >
      {/* Low-opacity emerald dot-matrix topographic contour field + crisp pin markers */}
      <svg
        viewBox="0 0 1000 580"
        preserveAspectRatio="none"
        className="pointer-events-none absolute inset-0 w-full h-full opacity-[0.22]"
        aria-hidden="true"
      >
        <defs>
          <pattern id="emerald-dot-matrix" width="22" height="22" patternUnits="userSpaceOnUse">
            <circle cx="1.5" cy="1.5" r="0.8" fill="rgba(20, 241, 149, 0.28)" />
          </pattern>
        </defs>
        <rect width="1000" height="580" fill="url(#emerald-dot-matrix)" opacity="0.45" />
        <path
          d="M-40 420 C 160 360, 290 460, 510 380 S 830 240, 1050 310"
          fill="none"
          stroke="#14F195"
          strokeWidth="0.7"
          strokeDasharray="2 4"
        />
        <path
          d="M-40 365 C 180 305, 330 410, 535 320 S 840 190, 1050 250"
          fill="none"
          stroke="#14F195"
          strokeWidth="0.65"
        />
        <path
          d="M-40 310 C 190 250, 355 360, 560 270 S 850 150, 1050 205"
          fill="none"
          stroke="rgba(255,255,255,0.4)"
          strokeWidth="0.5"
        />
        <path
          d="M-40 480 C 200 430, 360 510, 620 430 S 870 320, 1050 375"
          fill="none"
          stroke="rgba(255,255,255,0.3)"
          strokeWidth="0.5"
        />
        {/* Crisp topographic survey pin markers */}
        {positioned.map((p) => (
          <g key={`pin-${p.node.node_id}`} opacity="0.55">
            <line x1={p.x - 5} y1={p.y} x2={p.x + 5} y2={p.y} stroke="#14F195" strokeWidth="0.6" />
            <line x1={p.x} y1={p.y - 5} x2={p.x} y2={p.y + 5} stroke="#14F195" strokeWidth="0.6" />
          </g>
        ))}
      </svg>

      {/* Top metadata & minimal zoom controls */}
      <div className="absolute top-4 left-4 z-10 pointer-events-none font-mono text-[10px] tracking-[0.12em] uppercase text-[#8A9099] flex items-center gap-2.5">
        <span>{nodes.length} nodes</span>
        <span className="text-white/20">/</span>
        <span>{edges.length} traces</span>
        {(() => {
          const decoyNodeCount = nodes.filter((n) => n.role === 'DECOY_ALERT').length;
          const displayCount = decoyNodeCount > 0 ? decoyNodeCount : decoyAlerts.length;
          return displayCount > 0 ? (
            <>
              <span className="text-white/20">/</span>
              <span className="text-[#FFB020]">
                {displayCount} {displayCount === 1 ? 'decoy' : 'decoys'} severed
              </span>
            </>
          ) : null;
        })()}
      </div>

      <div className="absolute top-3.5 right-3.5 z-20 flex items-center gap-1 arch-surface rounded-[5px] px-1 py-0.5">
        <button
          type="button"
          onClick={() => setZoom((z) => Math.max(0.75, Math.round((z - 0.12) * 100) / 100))}
          aria-label="Zoom out topology"
          className="p-1 text-[#8A9099] hover:text-[#F4F1EA] cursor-pointer"
        >
          <Minus className="w-3.5 h-3.5" />
        </button>
        <span className="font-mono tabular-nums text-[10px] text-[#F4F1EA]/80 w-9 text-center">
          {Math.round(zoom * 100)}%
        </span>
        <button
          type="button"
          onClick={() => setZoom((z) => Math.min(1.5, Math.round((z + 0.12) * 100) / 100))}
          aria-label="Zoom in topology"
          className="p-1 text-[#8A9099] hover:text-[#F4F1EA] cursor-pointer"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          onClick={() => {
            setZoom(1);
            setPan({ x: 0, y: 0 });
          }}
          aria-label="Reset topology view"
          className="p-1 text-[#8A9099] hover:text-[#F4F1EA] cursor-pointer"
        >
          <RotateCcw className="w-3 h-3" />
        </button>
      </div>

      {/* Main SVG + Matte Architectural Module Stage */}
      <div
        className="w-full h-full flex items-center justify-center transition-transform duration-150 ease-out"
        style={{
          transform: `scale(${zoom}) translate3d(${pan.x}px, ${pan.y}px, 0)`,
        }}
      >
        <div className="relative w-full h-full max-w-[1040px] aspect-[1000/580]">
          <svg
            data-testid="causal-dag-svg"
            viewBox={`0 0 ${WORLD_W} ${WORLD_H}`}
            className="w-full h-full overflow-visible"
            role="img"
            aria-label="Architectural causal dependency topology"
          >
            {edges.map((edge, idx) => {
              const src = posMap.get(edge.source);
              const dst = posMap.get(edge.target);
              if (!src || !dst) return null;

              const verticalStack =
                !src.isRoot && Math.abs(dst.y - src.y) > 90 && Math.abs(dst.x - src.x) < 260;

              let pathD: string;
              let midX: number;
              let midY: number;

              if (verticalStack) {
                const down = dst.y > src.y;
                const x1 = src.x;
                const y1 = src.y + (down ? 44 : -44);
                const x2 = dst.x;
                const y2 = dst.y + (down ? -44 : 44);
                const cy = (y1 + y2) / 2;
                pathD = `M ${x1} ${y1} C ${x1} ${cy}, ${x2} ${cy}, ${x2} ${y2}`;
                midX = (x1 + x2) / 2;
                midY = cy;
              } else {
                const x1 = src.x + 118;
                const y1 = src.y;
                const x2 = dst.x - (dst.isDecoy ? 102 : 114);
                const y2 = dst.y;
                const dx = Math.max(60, Math.abs(x2 - x1) * 0.5);
                pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2} ${y2}`;
                midX = (x1 + x2) / 2;
                midY = (y1 + y2) / 2 - 12;
              }

              const energized = isNodeLit(src) && isNodeLit(dst);
              const isCausal = edge.is_causal_path && !dst.isDecoy;
              const edgeLabel = `${edge.relationship}${edge.temporal_delta_seconds !== null ? ` +${edge.temporal_delta_seconds}s` : ''}`;

              return (
                <g
                  key={`${edge.source}-${edge.target}-${idx}`}
                  opacity={energized ? 1 : 0.18}
                  style={{ transition: 'opacity 280ms ease' }}
                >
                  <path
                    d={pathD}
                    fill="none"
                    stroke={isCausal ? 'rgba(20, 241, 149, 0.44)' : 'rgba(138, 144, 153, 0.32)'}
                    strokeWidth={isCausal ? 1.15 : 0.9}
                    strokeDasharray={isCausal ? undefined : '4 5'}
                    className={isCausal ? 'trace-draw' : undefined}
                    style={{ animationDelay: `${idx * 120}ms` }}
                  />
                  {isCausal && energized && (
                    <path
                      d={pathD}
                      fill="none"
                      stroke="#FF4D00"
                      strokeWidth="1.25"
                      className="trace-pulse"
                    />
                  )}
                  <circle
                    cx={verticalStack ? src.x : src.x + 118}
                    cy={verticalStack ? src.y + (dst.y > src.y ? 44 : -44) : src.y}
                    r="2"
                    fill={isCausal ? '#14F195' : '#5B616A'}
                  />
                  <text
                    x={midX}
                    y={midY}
                    textAnchor="middle"
                    className="font-mono text-[9px] tabular-nums"
                    fill={isCausal ? '#8A9099' : '#5B616A'}
                    paintOrder="stroke"
                    stroke="#0D1012"
                    strokeWidth="6"
                    strokeLinejoin="round"
                  >
                    {edgeLabel}
                  </text>
                </g>
              );
            })}
          </svg>

          {/* Matte Dark-Metal Architectural Node Modules */}
          {positioned.map((p, idx) => {
            const lit = isNodeLit(p);
            const isSelected = selectedId === p.node.node_id;
            const leftPct = (p.x / WORLD_W) * 100;
            const topPct = (p.y / WORLD_H) * 100;

            if (p.isRoot) {
              return (
                <button
                  key={p.node.node_id}
                  data-topology-node="root"
                  type="button"
                  onClick={() => setSelectedId(p.node.node_id)}
                  style={{ left: `${leftPct}%`, top: `${topPct}%` }}
                  className={`module-enter arch-module absolute -translate-x-1/2 -translate-y-1/2 w-[240px] text-left rounded-[5px] pl-4 pr-3.5 py-3.5 transition-all duration-200 cursor-pointer ${
                    isSelected
                      ? 'border-white/30 -translate-y-[calc(50%+2px)]'
                      : 'hover:border-white/25 hover:-translate-y-[calc(50%+2px)]'
                  } ${lit ? 'opacity-100' : 'opacity-25'}`}
                >
                  <span
                    className="absolute left-0 top-0 bottom-0 w-[2px] bg-[#FF4D00] rounded-l-[5px]"
                    aria-hidden="true"
                  />
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 font-mono text-[9.5px] uppercase tracking-[0.13em] text-[#FF4D00]">
                      <span className="relative inline-flex items-center justify-center w-3.5 h-3.5">
                        <span className="absolute inset-0 rounded-full border border-[#FF4D00]/65" />
                        <span className="w-1.5 h-1.5 rounded-full bg-[#FF4D00]" />
                      </span>
                      Root Cause · #{p.node.temporal_rank}
                    </span>
                    <span className="font-mono text-[9.5px] text-[#8A9099] tabular-nums">
                      {p.node.anomaly_hits} hits
                    </span>
                  </div>
                  <div className="font-display text-[14.5px] font-semibold tracking-[-0.015em] text-[#F4F1EA] truncate mt-2">
                    {p.primaryLabel}
                  </div>
                  <div className="font-mono text-[10px] text-[#8A9099] truncate mt-0.5">
                    {p.secondaryLabel} · c {p.node.betweenness_centrality.toFixed(2)}
                  </div>
                  <div className="flex items-center justify-between mt-3 pt-2 border-t border-white/[0.07] font-mono text-[9.5px] text-[#8A9099] tabular-nums">
                    <span>E {fmtUtcShort(p.node.event_time)}</span>
                    <span>deg {p.node.in_degree}/{p.node.out_degree}</span>
                  </div>
                </button>
              );
            }

            if (p.isDecoy) {
              return (
                <button
                  key={p.node.node_id}
                  data-topology-node="decoy"
                  type="button"
                  onClick={() => setSelectedId(p.node.node_id)}
                  style={{ left: `${leftPct}%`, top: `${topPct}%`, animationDelay: `${idx * 80}ms` }}
                  className={`module-enter absolute -translate-x-1/2 -translate-y-1/2 w-[208px] text-left rounded-[4px] px-3.5 py-2.5 border border-dashed transition-all duration-200 cursor-pointer ${
                    isSelected
                      ? 'border-white/35 bg-[#141618]/90'
                      : 'border-white/[0.16] bg-[#0E1012]/70 hover:border-white/30'
                  } ${lit ? 'opacity-72' : 'opacity-20'}`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[9px] uppercase tracking-[0.13em] text-[#8A9099]">
                    <span>Decoy / Severed</span>
                    <span>#{p.node.temporal_rank}</span>
                  </div>
                  <div className="font-display text-xs font-medium text-[#8A9099] line-through truncate mt-1">
                    {p.primaryLabel}
                  </div>
                </button>
              );
            }

            return (
              <button
                key={p.node.node_id}
                data-topology-node="symptom"
                type="button"
                onClick={() => setSelectedId(p.node.node_id)}
                style={{ left: `${leftPct}%`, top: `${topPct}%`, animationDelay: `${idx * 80}ms` }}
                className={`module-enter arch-module absolute -translate-x-1/2 -translate-y-1/2 w-[230px] text-left rounded-[4px] px-3.5 py-2.5 transition-all duration-200 cursor-pointer ${
                  isSelected
                    ? 'border-[#14F195]/55 -translate-y-[calc(50%+2px)]'
                    : 'hover:border-white/25 hover:-translate-y-[calc(50%+2px)]'
                } ${lit ? 'opacity-100' : 'opacity-25'}`}
              >
                <div className="flex items-center justify-between gap-2 font-mono text-[9.5px] uppercase tracking-[0.12em]">
                  <span className="inline-flex items-center gap-1.5 text-[#8A9099]">
                    <span className="w-1.5 h-1.5 rounded-full bg-[#14F195]" />
                    #{p.node.temporal_rank}{' '}
                    {p.node.role === 'CASCADING_SYMPTOM' || p.node.in_degree > 0 ? 'Cascade' : 'Context'}
                  </span>
                  <span className="tabular-nums text-[#FFB020]">
                    {p.lagS !== null ? `+${p.lagS}s` : '—'}
                  </span>
                </div>
                <div className="font-display text-[13.5px] font-medium text-[#F4F1EA] truncate mt-1.5">
                  {p.primaryLabel}
                </div>
                <div className="flex items-center justify-between mt-2 pt-1.5 border-t border-white/[0.06] font-mono text-[9.5px] text-[#8A9099] tabular-nums">
                  <span className="truncate">{p.secondaryLabel}</span>
                  <span>c {p.node.betweenness_centrality.toFixed(2)} · {p.node.anomaly_hits}h</span>
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Floating Frosted Glass Node HUD Popover */}
      {selectedPos && (
        <div className="arch-panel absolute bottom-4 right-4 z-20 w-[280px] rounded-[6px] p-3.5 text-xs hidden md:block">
          <div className="flex items-start justify-between gap-2">
            <div className="min-w-0">
              <div className="micro-label text-[#8A9099]">
                {selectedPos.isRoot
                  ? 'Root Cause Module'
                  : selectedPos.isDecoy
                    ? 'Decoy / Severed'
                    : 'Node Telemetry'}
              </div>
              <div className="font-display text-sm font-semibold text-[#F4F1EA] truncate mt-1">
                {selectedPos.node.label}
              </div>
            </div>
            <button
              type="button"
              onClick={() => setSelectedId(null)}
              aria-label="Close node telemetry popover"
              className="text-[#8A9099] hover:text-[#F4F1EA] p-0.5 cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="grid grid-cols-4 gap-2 mt-3 pt-2.5 border-t border-white/[0.08] font-mono">
            <div>
              <div className="text-[9px] text-[#8A9099] uppercase">Cent.</div>
              <div className="text-xs text-[#F4F1EA] tabular-nums mt-0.5">
                {selectedPos.node.betweenness_centrality.toFixed(2)}
              </div>
            </div>
            <div>
              <div className="text-[9px] text-[#8A9099] uppercase">Deg</div>
              <div className="text-xs text-[#F4F1EA] tabular-nums mt-0.5">
                {selectedPos.node.in_degree}/{selectedPos.node.out_degree}
              </div>
            </div>
            <div>
              <div className="text-[9px] text-[#8A9099] uppercase">Hits</div>
              <div className="text-xs text-[#F4F1EA] tabular-nums mt-0.5">
                {selectedPos.node.anomaly_hits}
              </div>
            </div>
            <div>
              <div className="text-[9px] text-[#8A9099] uppercase">Lag</div>
              <div className="text-xs text-[#FFB020] tabular-nums mt-0.5">
                {selectedPos.lagS !== null ? `+${selectedPos.lagS}s` : '—'}
              </div>
            </div>
          </div>
          <div className="mt-2 font-mono text-[9.5px] text-[#8A9099] flex justify-between">
            <span>E: {fmtUtcShort(selectedPos.node.event_time)}</span>
            <span>A: {fmtUtcShort(selectedPos.node.alert_time)}</span>
          </div>
          {selectedPos.node.evidence_ids.length > 0 && (
            <div className="flex flex-wrap gap-1.5 mt-2.5 pt-2.5 border-t border-white/[0.08]">
              {selectedPos.node.evidence_ids.map((eid) => (
                <button
                  key={eid}
                  type="button"
                  onClick={() => onSelectEvidence?.(eid)}
                  className="font-mono text-[10px] px-2 py-0.5 rounded-[3px] border border-[#14F195]/30 text-[#14F195] bg-[#14F195]/[0.06] hover:bg-[#14F195]/[0.14] cursor-pointer"
                >
                  {eid}
                </button>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
