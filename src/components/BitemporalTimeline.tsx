import { useEffect, useMemo, useRef, useState } from 'react';
import { Pause, Play, RotateCcw } from 'lucide-react';
import type { CausalNode } from '../lib/types';

interface BitemporalTimelineProps {
  nodes: CausalNode[];
  onReplayTimeChange?: (timeMs: number | null) => void;
}

function fmtUtc(ts: string | null): string {
  if (!ts) return '—';
  const m = ts.match(/T(\d{2}:\d{2}:\d{2})/);
  return m ? `${m[1]}Z` : ts;
}

export function BitemporalTimeline({ nodes, onReplayTimeChange }: BitemporalTimelineProps) {
  const [playing, setPlaying] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const rafRef = useRef<number>(0);
  const startRef = useRef<number>(0);

  const { minMs, span, ordered } = useMemo(() => {
    const validMs = nodes
      .flatMap((n) => [
        n.event_time ? Date.parse(n.event_time) : NaN,
        n.alert_time ? Date.parse(n.alert_time) : NaN,
      ])
      .filter((v) => !Number.isNaN(v));
    const min = validMs.length > 0 ? Math.min(...validMs) : 0;
    const max = validMs.length > 0 ? Math.max(...validMs) : 60000;
    return {
      minMs: min,
      span: Math.max(60000, max - min),
      ordered: [...nodes].sort((a, b) => a.temporal_rank - b.temporal_rank).slice(0, 6),
    };
  }, [nodes]);

  useEffect(() => {
    cancelAnimationFrame(rafRef.current);
    setPlaying(false);
    setProgress(null);
    onReplayTimeChange?.(null);
  }, [nodes, onReplayTimeChange]);

  useEffect(() => {
    if (!playing) {
      cancelAnimationFrame(rafRef.current);
      return;
    }
    const durationMs = 4200;
    const baseOffset = (progress ?? 0) * durationMs;
    startRef.current = performance.now() - baseOffset;

    const tick = (now: number) => {
      const p = Math.min(1, (now - startRef.current) / durationMs);
      setProgress(p);
      onReplayTimeChange?.(minMs + p * span);
      if (p < 1) {
        rafRef.current = requestAnimationFrame(tick);
      } else {
        setPlaying(false);
      }
    };
    rafRef.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafRef.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, minMs, span]);

  const toggleReplay = () => {
    if (playing) {
      setPlaying(false);
      return;
    }
    if (progress === null || progress >= 1) {
      setProgress(0);
      onReplayTimeChange?.(minMs);
    }
    setPlaying(true);
  };

  const resetReplay = () => {
    cancelAnimationFrame(rafRef.current);
    setPlaying(false);
    setProgress(null);
    onReplayTimeChange?.(null);
  };

  if (nodes.length === 0) {
    return null;
  }

  return (
    <div className="arch-panel rounded-[6px] p-4 space-y-3">
      <div className="flex items-center justify-between gap-3">
        <div>
          <div className="micro-label text-[#F4F1EA]">Bitemporal Precision Ruler</div>
          <div className="flex items-center gap-3 mt-1 font-mono text-[9.5px] text-[#8A9099]">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 rounded-full bg-[#14F195]" />
              Event UTC
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-1.5 h-1.5 bg-[#E54814]" />
              Alert UTC
            </span>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {progress !== null && (
            <button
              type="button"
              onClick={resetReplay}
              aria-label="Reset replay"
              className="p-1.5 rounded-[4px] border border-white/[0.12] text-[#8A9099] hover:text-[#F4F1EA] cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
            </button>
          )}
          <button
            type="button"
            onClick={toggleReplay}
            data-testid="replay-toggle"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] font-mono text-[10px] uppercase tracking-[0.12em] font-medium border border-white/[0.14] text-[#F4F1EA] bg-white/[0.04] hover:bg-white/[0.08] cursor-pointer"
          >
            {playing ? <Pause className="w-3 h-3 text-[#E54814]" /> : <Play className="w-3 h-3 text-[#14F195]" />}
            {playing ? 'Pause' : 'Play Replay'}
          </button>
        </div>
      </div>

      <div className="relative space-y-2.5 pt-1">
        {progress !== null && (
          <div
            className="pointer-events-none absolute top-0 bottom-0 w-px z-10 bg-[#14F195]/80"
            style={{ left: `${Math.max(0, Math.min(100, progress * 100))}%` }}
            aria-hidden="true"
          />
        )}

        {ordered.map((node) => {
          const evMs = node.event_time ? Date.parse(node.event_time) : NaN;
          const alMs = node.alert_time ? Date.parse(node.alert_time) : NaN;
          const evPct = !Number.isNaN(evMs) ? ((evMs - minMs) / span) * 100 : null;
          const alPct = !Number.isNaN(alMs) ? ((alMs - minMs) / span) * 100 : null;
          const lagS =
            !Number.isNaN(evMs) && !Number.isNaN(alMs) ? Math.round((alMs - evMs) / 1000) : null;
          const isLit =
            progress === null ? true : !Number.isNaN(evMs) ? evMs <= minMs + progress * span : true;

          return (
            <div
              key={node.node_id}
              className={`space-y-1 transition-opacity duration-200 ${isLit ? 'opacity-100' : 'opacity-30'}`}
            >
              <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                <span className="text-[#F4F1EA]/90 truncate max-w-[200px]">{node.node_id}</span>
                <span className="tabular-nums text-[#8A9099] shrink-0">
                  {lagS !== null ? `+${lagS}s` : '—'}
                </span>
              </div>

              <div className="relative h-3.5 flex items-center">
                <div className="w-full h-px bg-white/[0.1]" />
                {evPct !== null && alPct !== null && (
                  <div
                    className="absolute h-px bg-[#14F195]/55"
                    style={{
                      left: `${Math.min(evPct, alPct)}%`,
                      width: `${Math.max(1, Math.abs(alPct - evPct))}%`,
                    }}
                  />
                )}
                {evPct !== null && (
                  <span
                    className="absolute w-1.5 h-1.5 rounded-full bg-[#14F195] -translate-x-1/2"
                    style={{ left: `${evPct}%` }}
                    title={`Event UTC: ${node.event_time}`}
                  />
                )}
                {alPct !== null && (
                  <span
                    className="absolute w-1.5 h-1.5 bg-[#E54814] -translate-x-1/2"
                    style={{ left: `${alPct}%` }}
                    title={`Alert UTC: ${node.alert_time}`}
                  />
                )}
              </div>

              <div className="flex justify-between font-mono tabular-nums text-[9px] text-[#5B616A]">
                <span>{fmtUtc(node.event_time)}</span>
                <span>{fmtUtc(node.alert_time)}</span>
              </div>
            </div>
          );
        })}
      </div>

      {progress !== null && (
        <input
          type="range"
          min={0}
          max={1}
          step={0.01}
          value={progress}
          aria-label="Replay timeline scrubber"
          onChange={(e) => {
            const val = Number(e.target.value);
            setPlaying(false);
            setProgress(val);
            onReplayTimeChange?.(minMs + val * span);
          }}
          className="w-full accent-[#14F195] h-1 bg-white/10 rounded-[2px] cursor-pointer"
        />
      )}
    </div>
  );
}
