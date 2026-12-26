import { Download } from 'lucide-react';
import { renderModelConfigMarkdown } from '../lib/dagnosisEngine';
import type {
  AuditLogEntry,
  CitationVerificationReport,
  Hypothesis,
  HypothesisLoopRecord,
  TraceEntry,
  UsageDeclaration,
} from '../lib/types';

interface TraceUsageViewProps {
  trace: TraceEntry[];
  usage: UsageDeclaration;
  jsonl: string;
  auditLog: AuditLogEntry[];
  hypotheses?: Hypothesis[];
  citationVerification?: CitationVerificationReport;
  loopHistory?: HypothesisLoopRecord[];
}

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function TraceUsageView({
  trace,
  usage,
  jsonl,
  auditLog,
  hypotheses = [],
  citationVerification,
  loopHistory = [],
}: TraceUsageViewProps) {
  return (
    <div className="space-y-6 module-enter">
      {/* Config & Governance + Usage Declaration */}
      <div className="arch-panel rounded-[6px] overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="micro-label text-[#14F195]">Config, Governance &amp; Provenance</div>
            <h2 className="font-display text-2xl font-semibold tracking-[-0.025em] text-[#F4F1EA] mt-1">
              Usage Declaration &amp; Model Config
            </h2>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() =>
                triggerDownload(
                  `${usage.incident_id}_usage_declaration.json`,
                  JSON.stringify(usage, null, 2),
                  'application/json',
                )
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[4px] border border-white/[0.12] bg-white/[0.025] text-[11px] font-mono text-[#F4F1EA] hover:border-white/[0.28] hover:bg-white/[0.05] transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#14F195]" />
              usage_declaration.json
            </button>
            <button
              type="button"
              onClick={() =>
                triggerDownload(
                  `${usage.incident_id}_MODEL_CONFIG.md`,
                  renderModelConfigMarkdown(usage),
                  'text/markdown',
                )
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[4px] border border-white/[0.12] bg-white/[0.025] text-[11px] font-mono text-[#F4F1EA] hover:border-white/[0.28] hover:bg-white/[0.05] transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-[#14F195]" />
              MODEL_CONFIG.md
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 divide-x divide-white/[0.07]">
          <div className="p-5">
            <div className="micro-label text-[#8A9099]">Model &amp; Mode</div>
            <div className="mt-2 font-mono text-sm font-semibold text-[#F4F1EA]">{usage.model_name}</div>
            <div className="text-[11px] text-[#8A9099] mt-1">{usage.analysis_mode}</div>
          </div>
          <div className="p-5">
            <div className="micro-label text-[#8A9099]">Temp / Top-P / Seed / MaxTok</div>
            <div className="mt-2 font-mono tabular-nums text-sm font-semibold text-[#F4F1EA]">
              {usage.temperature} · {usage.top_p} · {usage.seed} · {usage.max_tokens}
            </div>
            <div className="text-[11px] text-[#8A9099] mt-1">Prompt v{usage.prompt_version} · {usage.loop_count} loop(s)</div>
          </div>
          <div className="p-5">
            <div className="micro-label text-[#8A9099]">Tokens (In / Out)</div>
            <div className="mt-2 font-mono tabular-nums text-sm font-semibold text-[#14F195]">
              {usage.input_tokens} / {usage.output_tokens}
            </div>
            <div className="text-[11px] text-[#8A9099] mt-1">
              Total {usage.total_tokens} · {usage.llm_call_count} call(s)
            </div>
          </div>
          <div className="p-5">
            <div className="micro-label text-[#8A9099]">Tool Calls / Latency</div>
            <div className="mt-2 font-mono tabular-nums text-sm font-semibold text-[#FFB020]">
              {usage.tool_call_count} · {usage.total_latency_ms} ms
            </div>
            <div className="text-[11px] text-[#8A9099] mt-1 truncate">{usage.external_services.join(', ')}</div>
          </div>
        </div>

        <div className="px-6 py-3 border-t border-white/[0.07] bg-[#090B0C]/70 flex flex-wrap gap-x-6 gap-y-1 text-[10px] font-mono text-[#8A9099]">
          {Object.entries(usage.prompt_hashes).map(([name, digest]) => (
            <span key={name}>
              {name}: <span className="text-[#14F195]">{digest}</span>
            </span>
          ))}
        </div>
      </div>

      {/* Hypothesis Loop-Back History */}
      {loopHistory.length > 0 && (
        <div className="arch-panel rounded-[6px] p-5 space-y-3">
          <div className="micro-label text-[#FFB020]">Hypothesis Loop-Back (Diagnosis → Investigation)</div>
          <div className="space-y-2">
            {loopHistory.map((lp) => (
              <div key={lp.loop_id} className="arch-surface rounded-[4px] p-3.5 text-xs flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="font-mono text-[11px] font-semibold text-[#FFB020]">
                    Loop #{lp.loop_id}: {lp.from_stage} → {lp.to_stage}
                  </div>
                  <div className="text-[#F4F1EA]/85 mt-0.5">{lp.reason}</div>
                  <div className="font-mono text-[10px] text-[#8A9099] mt-0.5">
                    New evidence: {lp.new_evidence_retrieved.join(', ') || 'none'}
                  </div>
                </div>
                <div className="font-mono text-xs tabular-nums text-[#14F195]">
                  {lp.confidence_before.toFixed(2)} → {lp.confidence_after.toFixed(2)}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Programmatic Citation Verification Summary */}
      {citationVerification && (
        <div className="arch-panel rounded-[6px] p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="micro-label text-[#8A9099]">Deterministic Post-LLM Gate</div>
              <h3 className="font-display text-lg font-semibold text-[#F4F1EA] mt-0.5">
                Programmatic Evidence Citation Verifier
              </h3>
            </div>
            <span
              className={`font-mono text-[10px] uppercase tracking-[0.12em] px-2.5 py-1 rounded-[4px] border ${
                citationVerification.downgraded_insufficient
                  ? 'border-[#FFB020]/40 text-[#FFB020] bg-[#FFB020]/[0.08]'
                  : 'border-[#14F195]/40 text-[#14F195] bg-[#14F195]/[0.08]'
              }`}
            >
              {citationVerification.verified_count}/{citationVerification.total_submitted} Verified · {citationVerification.repaired_count} Repaired · {citationVerification.unverified_removed} Removed
            </span>
          </div>
          {citationVerification.notes.length > 0 && (
            <ul className="space-y-1 font-mono text-[11px] text-[#8A9099]">
              {citationVerification.notes.map((n, i) => (
                <li key={i}>• {n}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Hypothesis & Adversarial Critic Table */}
      {hypotheses.length > 0 && (
        <div className="arch-panel rounded-[6px] overflow-hidden">
          <div className="px-6 py-4 border-b border-white/[0.08]">
            <div className="micro-label text-[#8A9099]">Stage 2 &amp; 3 Falsification</div>
            <h3 className="font-display text-lg font-semibold text-[#F4F1EA] mt-1">
              Competing Hypotheses &amp; Critic Verdicts
            </h3>
          </div>
          <div className="divide-y divide-white/[0.06]">
            {hypotheses.map((h) => (
              <div key={h.hypothesis_id} className="p-5 flex flex-col sm:flex-row sm:items-start justify-between gap-3 text-xs">
                <div className="space-y-1">
                  <div className="font-mono text-[10.5px] text-[#8A9099]">
                    {h.hypothesis_id} · Root: <span className="text-[#F4F1EA]">{h.proposed_root_node}</span> · Domain: {h.failure_domain}
                  </div>
                  <div className={`font-medium text-sm ${h.critic_verdict === 'FALSIFIED' ? 'line-through text-[#8A9099]' : 'text-[#F4F1EA]'}`}>
                    {h.title}
                  </div>
                  <p className="text-[#8A9099] leading-relaxed">{h.critic_notes}</p>
                </div>
                <div className="shrink-0 text-right font-mono space-y-1">
                  <div
                    className={`text-[10.5px] font-semibold uppercase ${
                      h.critic_verdict === 'SURVIVED'
                        ? 'text-[#14F195]'
                        : h.critic_verdict === 'FALSIFIED'
                          ? 'text-[#FF2A55]'
                          : 'text-[#FFB020]'
                    }`}
                  >
                    {h.critic_verdict}
                  </div>
                  <div className="text-[11px] text-[#8A9099] tabular-nums">
                    {h.initial_confidence.toFixed(2)} → <span className="text-[#F4F1EA]">{h.revised_confidence.toFixed(2)}</span>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Reasoning Trace Table */}
      <div className="arch-panel rounded-[6px] overflow-hidden">
        <div className="px-6 py-4 border-b border-white/[0.08] flex flex-wrap items-center justify-between gap-4">
          <div>
            <div className="micro-label text-[#8A9099]">Step-by-Step Evidence Chain</div>
            <h2 className="font-display text-xl font-semibold text-[#F4F1EA] mt-1">
              Reasoning Trace (<span className="font-mono text-sm text-[#14F195]">reasoning_trace.jsonl</span>)
            </h2>
          </div>
          <button
            type="button"
            onClick={() => triggerDownload(`${usage.incident_id}_reasoning_trace.jsonl`, jsonl, 'application/x-ndjson')}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-[4px] border border-white/[0.12] bg-white/[0.025] text-[11px] font-mono text-[#F4F1EA] hover:border-white/[0.28] hover:bg-white/[0.05] transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#14F195]" />
            Download JSONL
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/[0.08] bg-white/[0.02] micro-label text-[#8A9099]">
                <th className="py-3 px-5">#</th>
                <th className="py-3 px-4">Stage</th>
                <th className="py-3 px-4">Tool</th>
                <th className="py-3 px-4">Evidence IDs</th>
                <th className="py-3 px-4">Verdict</th>
                <th className="py-3 px-4 text-right">Delta</th>
                <th className="py-3 px-5">Notes</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {trace.map((entry) => (
                <tr key={entry.step_index} className="hover:bg-white/[0.02] align-top">
                  <td className="py-3.5 px-5 font-mono tabular-nums text-[#8A9099]">{entry.step_index}</td>
                  <td className="py-3.5 px-4 font-mono text-[#F4F1EA] whitespace-nowrap">{entry.stage}</td>
                  <td className="py-3.5 px-4 font-mono text-[#8A9099] whitespace-nowrap">{entry.tool_called}</td>
                  <td className="py-3.5 px-4 font-mono text-[#14F195]">{entry.evidence_ids_retrieved.join(', ') || '—'}</td>
                  <td className="py-3.5 px-4 font-mono font-semibold text-[#F4F1EA] whitespace-nowrap">
                    {entry.critic_verdict ?? '—'}
                  </td>
                  <td className="py-3.5 px-4 font-mono tabular-nums text-right text-[#14F195] whitespace-nowrap">
                    {entry.confidence_delta >= 0 ? `+${entry.confidence_delta.toFixed(2)}` : entry.confidence_delta.toFixed(2)}
                  </td>
                  <td className="py-3.5 px-5 text-[#8A9099] min-w-[240px]">{entry.notes}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {auditLog.length > 0 && (
        <div className="arch-panel rounded-[6px] overflow-hidden">
          <div className="px-6 py-4 border-b border-white/[0.08]">
            <div className="micro-label text-[#FF4D00]">Immutable Append-Only Ledger</div>
            <h2 className="font-display text-lg font-semibold text-[#F4F1EA] mt-1">
              Human Approval Audit (<span className="font-mono text-sm text-[#14F195]">approval_audit.jsonl</span>)
            </h2>
          </div>
          <div className="divide-y divide-white/[0.06] text-xs">
            {auditLog.map((rec, i) => (
              <div key={`${rec.timestamp}-${i}`} className="px-6 py-3.5 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="font-mono text-[#8A9099] mr-2">rev {rec.revision}</span>
                  <span className="font-mono text-[#F4F1EA]/80">{rec.previous_status}</span>
                  <span className="text-[#8A9099] mx-1.5">→</span>
                  <span
                    className={
                      rec.new_status === 'APPROVE'
                        ? 'font-mono font-semibold text-[#14F195]'
                        : rec.new_status === 'REJECT'
                          ? 'font-mono font-semibold text-[#FF2A55]'
                          : 'font-mono font-semibold text-[#FFB020]'
                    }
                  >
                    {rec.new_status}
                  </span>
                  <span className="text-[#8A9099] mx-2">by</span>
                  <span className="text-[#F4F1EA] font-medium">{rec.reviewer}</span>
                  {rec.rationale && <span className="text-[#8A9099] ml-2">— {rec.rationale}</span>}
                </div>
                <span className="font-mono text-[10px] text-[#8A9099]">{rec.timestamp}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
