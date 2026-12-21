import type { EvidenceArtifact } from '../lib/types';

interface DiffViewerProps {
  artifacts: EvidenceArtifact[];
}

export function DiffViewer({ artifacts }: DiffViewerProps) {
  const diffArtifacts = artifacts.filter(
    (a) => a.diff_changes.length > 0 || a.artifact_type === 'diff' || a.artifact_type === 'schema',
  );

  if (diffArtifacts.length === 0) {
    return null;
  }

  return (
    <div className="arch-panel rounded-[6px] overflow-hidden">
      <div className="px-5 py-3 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="micro-label text-[#8A9099]">Parsed Structural Changes</div>
          <h3 className="font-display text-base font-semibold text-[#F4F1EA] mt-0.5">
            Schema & Commit Diff Inspector
          </h3>
        </div>
        <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#8A9099]">
          {diffArtifacts.length} artifact{diffArtifacts.length === 1 ? '' : 's'}
        </span>
      </div>
      <div className="divide-y divide-white/[0.06]">
        {diffArtifacts.map((art) => (
          <div key={art.evidence_id} className="p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="font-mono text-[#F4F1EA]">
                <span className="text-[#14F195] mr-2">{art.evidence_id}</span>
                {art.source_path}
              </div>
              {art.risk_signals.length > 0 && (
                <div className="font-mono text-[10px] uppercase tracking-[0.1em] text-[#D99B26]">
                  {art.risk_signals.join(' · ')}
                </div>
              )}
            </div>
            <pre className="rounded-[4px] bg-[#090B0C] border border-white/[0.07] p-3.5 font-mono text-[11px] overflow-x-auto leading-relaxed">
              {art.masked_excerpt.split('\n').map((line, i) => {
                const isAdd = /^L\d+:\s*\+(?!\+\+)/.test(line) || (line.startsWith('+') && !line.startsWith('+++'));
                const isRem = /^L\d+:\s*-(?!--)/.test(line) || (line.startsWith('-') && !line.startsWith('---'));
                const isQuar = line.includes('[QUARANTINED_UNTRUSTED_TEXT]');
                return (
                  <div
                    key={i}
                    className={
                      isQuar
                        ? 'text-[#F08A66] bg-[#E54814]/12 px-2 -mx-2 border-l-2 border-[#E54814]'
                        : isAdd
                          ? 'text-[#14F195] bg-[#14F195]/[0.07] px-2 -mx-2 border-l-2 border-[#14F195]/55'
                          : isRem
                            ? 'text-[#E58A70] bg-[#E54814]/[0.08] px-2 -mx-2 border-l-2 border-[#E54814]/55'
                            : 'text-[#8A9099]'
                    }
                  >
                    {line || ' '}
                  </div>
                );
              })}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
