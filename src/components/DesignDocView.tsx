import { useEffect, useState } from 'react';
import { Download } from 'lucide-react';

export function DesignDocView() {
  const [markdown, setMarkdown] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch('/api/design-doc');
        const data = await res.json();
        if (!res.ok) throw new Error(data.error ?? 'Failed to load design document');
        if (active) setMarkdown(String(data.content ?? ''));
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to fetch design document');
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  function handleDownload() {
    const blob = new Blob([markdown], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'DAGnosis_design_document.md';
    a.click();
    URL.revokeObjectURL(url);
  }

  async function downloadStaticDoc(relPath: string, downloadName: string) {
    const res = await fetch(`/api/repo/file?path=${encodeURIComponent(relPath)}`);
    const data = await res.json();
    if (!res.ok) return;
    const blob = new Blob([String(data.content ?? '')], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = downloadName;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-5 module-enter">
      <div className="arch-panel rounded-[6px] p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="micro-label text-[#14F195]">Deliverables &amp; Architecture Documentation</div>
          <h2 className="font-display text-2xl font-semibold tracking-[-0.025em] text-[#F4F1EA] mt-1">
            4-Page Design Document &amp; Governance Packs
          </h2>
          <p className="text-xs text-[#8A9099] mt-1">
            Problem &amp; threat model, zero-trust read-only boundaries, bitemporal causal graph, epistemic honesty, and Level 2 remediation
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={handleDownload}
            disabled={!markdown}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-[11px] font-mono text-[#F4F1EA] rounded-[4px] border border-white/[0.12] bg-white/[0.025] hover:border-white/[0.28] hover:bg-white/[0.05] transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#14F195]" />
            Design Doc (.md)
          </button>
          <button
            type="button"
            onClick={() => void downloadStaticDoc('MODEL_CONFIG.md', 'MODEL_CONFIG.md')}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-[11px] font-mono text-[#F4F1EA] rounded-[4px] border border-white/[0.12] bg-white/[0.025] hover:border-white/[0.28] cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#14F195]" />
            MODEL_CONFIG.md
          </button>
          <button
            type="button"
            onClick={() => void downloadStaticDoc('THIRD_PARTY_NOTICES.md', 'THIRD_PARTY_NOTICES.md')}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-[11px] font-mono text-[#F4F1EA] rounded-[4px] border border-white/[0.12] bg-white/[0.025] hover:border-white/[0.28] cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#14F195]" />
            THIRD_PARTY_NOTICES.md
          </button>
          <button
            type="button"
            onClick={() => void downloadStaticDoc('BUILD_PROVENANCE.md', 'BUILD_PROVENANCE.md')}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-[11px] font-mono text-[#F4F1EA] rounded-[4px] border border-white/[0.12] bg-white/[0.025] hover:border-white/[0.28] cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#14F195]" />
            BUILD_PROVENANCE.md
          </button>
        </div>
      </div>

      {error && (
        <div className="text-xs text-[#F2B8A6] bg-[#FF4D00]/12 border border-[#FF4D00]/35 rounded-[4px] px-4 py-3">{error}</div>
      )}

      <div className="arch-panel rounded-[6px] p-6 md:p-10">
        {loading ? (
          <div className="text-sm text-[#8A9099]">Loading design document…</div>
        ) : (
          <article className="max-w-4xl space-y-3 text-sm text-[#F4F1EA]/85 leading-relaxed">
            {markdown.split('\n').map((line, idx) => {
              if (line.startsWith('# ')) {
                return (
                  <h1 key={idx} className="font-display text-3xl font-bold tracking-[-0.03em] text-[#F4F1EA] pt-2 pb-1">
                    {line.slice(2)}
                  </h1>
                );
              }
              if (line.startsWith('## ')) {
                return (
                  <h2 key={idx} className="font-display text-xl font-semibold text-[#F4F1EA] pt-6 border-t border-white/[0.08] mt-6">
                    {line.slice(3)}
                  </h2>
                );
              }
              if (line.startsWith('### ')) {
                return (
                  <h3 key={idx} className="font-mono text-xs uppercase tracking-[0.12em] text-[#14F195] pt-3">
                    {line.slice(4)}
                  </h3>
                );
              }
              if (line.startsWith('---') || line.startsWith('```')) return null;
              if (line.startsWith('| ')) {
                return (
                  <div key={idx} className="font-mono text-xs text-[#F4F1EA]/85 bg-[#090B0C] px-3 py-1.5 border border-white/[0.08] rounded-[4px]">
                    {line}
                  </div>
                );
              }
              if (line.startsWith('- ') || /^\d+\.\s/.test(line)) {
                return (
                  <p key={idx} className="pl-4 text-[#F4F1EA]/80">
                    {line}
                  </p>
                );
              }
              if (!line.trim()) return <div key={idx} className="h-1" />;
              return <p key={idx} className="text-[#F4F1EA]/75">{line}</p>;
            })}
          </article>
        )}
      </div>
    </div>
  );
}
