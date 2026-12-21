import { useState } from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import type { EvidenceArtifact, SanitizationResult } from '../lib/types';

interface SecuritySandboxProps {
  artifacts: EvidenceArtifact[];
  incidentId: string;
}

export function SecuritySandbox({ artifacts, incidentId }: SecuritySandboxProps) {
  const [inputText, setInputText] = useState('');
  const [sandboxResult, setSandboxResult] = useState<SanitizationResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function runSanitize() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/sanitize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: inputText }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Sanitization failed');
      setSandboxResult(data as SanitizationResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to sanitize input');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6 module-enter">
      <div className="arch-panel rounded-[6px] p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="micro-label text-[#14F195]">Zero-Trust Sanitizer</div>
            <h2 className="font-display text-2xl font-semibold tracking-[-0.025em] text-[#F4F1EA] mt-1">
              Pre-LLM Secret Masking & Injection Quarantine
            </h2>
            <p className="text-xs text-[#8A9099] mt-1">
              Runs the deterministic firewall enforced before any telemetry reaches Gemini or output packages.
            </p>
          </div>
          <button
            type="button"
            onClick={runSanitize}
            disabled={loading || !inputText.trim()}
            className="px-4 py-2 text-[11px] font-mono uppercase tracking-[0.12em] font-semibold text-[#FFF8F5] bg-[#E54814] rounded-[4px] hover:bg-[#F0521E] disabled:opacity-45 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {loading ? 'Sanitizing…' : 'Run Sanitizer'}
          </button>
        </div>

        <label className="block space-y-2">
          <span className="micro-label text-[#8A9099]">Raw Untrusted Telemetry Input</span>
          <textarea
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            rows={5}
            placeholder="Paste logs, DSNs, bearer tokens, emails, IPs, or suspect prompt-injection text to verify masking and <<<UNTRUSTED_DATA>>> quarantine…"
            className="w-full rounded-[4px] border border-white/[0.1] bg-[#090B0C] p-4 font-mono text-xs text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/[0.28]"
          />
        </label>

        {error && (
          <div className="text-xs text-[#F2B8A6] bg-[#E54814]/12 border border-[#E54814]/35 rounded-[4px] px-4 py-3">
            {error}
          </div>
        )}

        {sandboxResult && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-1">
            <div className="arch-surface rounded-[4px] p-4 space-y-2">
              <div className="flex items-center justify-between">
                <span className="micro-label text-[#8A9099]">Redactions & Integrity</span>
                <span className="font-mono tabular-nums text-xs font-semibold text-[#14F195]">
                  {sandboxResult.totalRedactions} masked
                </span>
              </div>
              <div className="text-[11px] font-mono text-[#8A9099]">
                SHA-256: {sandboxResult.sha256Hash.slice(0, 28)}…
              </div>
              <div className="text-xs text-[#F4F1EA]/90">
                {Object.entries(sandboxResult.redactionCounts).length > 0
                  ? Object.entries(sandboxResult.redactionCounts)
                      .map(([k, v]) => `${k}: ${v}`)
                      .join(' · ')
                  : 'No secret or PII patterns matched.'}
              </div>
            </div>

            <div className="arch-surface rounded-[4px] p-4 space-y-2">
              <div className="flex items-center gap-2 text-xs font-semibold">
                {sandboxResult.injectionDetected ? (
                  <>
                    <ShieldAlert className="w-4 h-4 text-[#E54814] shrink-0" />
                    <span className="text-[#F07A56]">
                      Prompt Injection Quarantined ({sandboxResult.injectionPatterns.length})
                    </span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="w-4 h-4 text-[#14F195] shrink-0" />
                    <span className="text-[#14F195]">No Injection Directives Detected</span>
                  </>
                )}
              </div>
              <div className="text-xs font-mono text-[#8A9099]">
                {sandboxResult.injectionDetected
                  ? sandboxResult.injectionPatterns.join(' · ')
                  : 'Passed injection heuristic scan cleanly.'}
              </div>
            </div>

            <div className="lg:col-span-2 space-y-2">
              <div className="micro-label text-[#8A9099]">
                Quarantined Output Passed to Reasoning Layer
              </div>
              <pre className="p-4 rounded-[4px] bg-[#090B0C] border border-white/[0.1] text-[#14F195]/90 font-mono text-xs overflow-x-auto leading-relaxed">
                {sandboxResult.quarantinedText}
              </pre>
            </div>
          </div>
        )}
      </div>

      <div className="arch-panel rounded-[6px] overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08]">
          <div className="micro-label text-[#8A9099]">Per-Artifact Audit</div>
          <h3 className="font-display text-lg font-semibold text-[#F4F1EA] mt-1">
            Active Incident Security Ledger{incidentId ? ` — ${incidentId}` : ''}
          </h3>
        </div>
        {artifacts.length === 0 ? (
          <div className="p-6 text-xs text-[#8A9099]">
            No active incident artifacts loaded. Ingest a bundle and run an investigation to inspect per-artifact redaction and quarantine envelopes.
          </div>
        ) : (
          <div className="divide-y divide-white/[0.06]">
            {artifacts.map((art) => {
              const redactTotal = Object.values(art.redaction_counts).reduce((a, b) => a + b, 0);
              return (
                <div key={art.evidence_id} className="p-5 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="font-medium text-[#F4F1EA]">
                      <span className="font-mono text-[#14F195] mr-2">{art.evidence_id}</span>
                      {art.source_path}
                      <span className="text-white/20 mx-2">·</span>
                      <span className="micro-label text-[#8A9099]">{art.artifact_type}</span>
                    </div>
                    <div className="font-mono tabular-nums text-[11px] text-[#8A9099]">
                      {redactTotal} redacted ·{' '}
                      <span className={art.injection_detected ? 'text-[#E54814] font-semibold' : 'text-[#14F195]'}>
                        {art.injection_detected ? `Quarantined (${art.injection_patterns.join(', ')})` : 'Clean'}
                      </span>
                    </div>
                  </div>
                  <div className="font-mono text-[10px] text-[#8A9099]">
                    SHA-256: {art.sha256_hash}
                  </div>
                  <pre className="p-3.5 rounded-[4px] bg-[#090B0C] border border-white/[0.08] font-mono text-[11px] text-[#F4F1EA]/85 overflow-x-auto max-h-48">
                    {art.quarantined_payload ?? art.masked_excerpt}
                  </pre>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
