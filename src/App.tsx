import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { BitemporalTimeline } from './components/BitemporalTimeline';
import { ConfidenceArcGauge } from './components/ConfidenceArcGauge';
import { CustomIncidentModal } from './components/CustomIncidentModal';
import { DesignDocView } from './components/DesignDocView';
import { DiffViewer } from './components/DiffViewer';
import { RepoExplorer } from './components/RepoExplorer';
import { SecuritySandbox } from './components/SecuritySandbox';
import { SpatialTopologyCanvas } from './components/SpatialTopologyCanvas';
import { TraceUsageView } from './components/TraceUsageView';
import type {
  AuditLogEntry,
  HumanDecision,
  IncidentSummary,
  InvestigationResponse,
} from './lib/types';

type NavView = 'command' | 'security' | 'trace' | 'repo' | 'docs';
type ExportKey = 'json' | 'md' | 'trace' | 'usage';

const STAGES = ['Observe', 'Investigate', 'Diagnose', 'Recommend', 'Package'] as const;

function downloadFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function gateLabel(status: HumanDecision): string {
  if (status === 'APPROVE') return 'APPROVED';
  if (status === 'REJECT') return 'REJECTED';
  if (status === 'SEND_BACK') return 'SENT_BACK';
  return 'PENDING';
}

export default function App() {
  const [view, setView] = useState<NavView>('command');
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<string>('');
  const [geminiConfigured, setGeminiConfigured] = useState<boolean | null>(null);
  const [modelName, setModelName] = useState<string>('gemini-helium');
  const [loading, setLoading] = useState(false);
  const [activeStage, setActiveStage] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationResponse | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);

  const [replayTimeMs, setReplayTimeMs] = useState<number | null>(null);
  const [focusedEvidenceId, setFocusedEvidenceId] = useState<string | null>(null);

  const [reviewer, setReviewer] = useState('on-call-sre');
  const [feedback, setFeedback] = useState('');
  const [submittingGate, setSubmittingGate] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [downloadedKey, setDownloadedKey] = useState<ExportKey | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3200);
  }, []);

  const refreshIncidents = useCallback(async () => {
    const incRes = await fetch('/api/incidents');
    const incData = await incRes.json();
    const list = (incData.incidents ?? []) as IncidentSummary[];
    setIncidents(list);
    return list;
  }, []);

  const runInvestigation = useCallback(
    async (incidentId: string, feedbackText = '') => {
      if (!incidentId) {
        setIngestOpen(true);
        return;
      }
      setLoading(true);
      setError(null);
      setActiveStage(1);
      setReplayTimeMs(null);
      try {
        const timer = setTimeout(() => setActiveStage(2), 600);
        const timer2 = setTimeout(() => setActiveStage(3), 1800);
        const res = await fetch('/api/investigate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ incidentId, seed: 42, feedback: feedbackText }),
        });
        clearTimeout(timer);
        clearTimeout(timer2);
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error ?? `Live Gemini investigation failed (${res.status}).`);
        }
        setActiveStage(5);
        const typed = data as InvestigationResponse;
        setResult(typed);
        setFeedback(typed.package.human_gate.rationale ?? '');
        setFocusedEvidenceId(null);
        showToast(
          feedbackText
            ? `Re-investigated ${incidentId} (rev ${typed.package.revision})`
            : `Completed ${incidentId} · ${typed.package.diagnosis.status}`,
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Investigation failed.');
        setActiveStage(0);
      } finally {
        setLoading(false);
      }
    },
    [showToast],
  );

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [statusRes, list] = await Promise.all([fetch('/api/status'), refreshIncidents()]);
        const statusData = await statusRes.json();
        if (!active) return;
        setGeminiConfigured(Boolean(statusData.geminiConfigured));
        if (typeof statusData.modelName === 'string') setModelName(statusData.modelName);
        if (list.length > 0) {
          setSelectedIncident(list[0].id);
        }
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to reach DAGnosis backend.');
      }
    })();
    return () => {
      active = false;
    };
  }, [refreshIncidents]);

  async function handleGateDecision(decision: HumanDecision) {
    if (!result) return;
    setSubmittingGate(true);
    setError(null);
    try {
      const res = await fetch('/api/approval', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incidentId: result.package.incident_id,
          decision,
          reviewer: reviewer.trim() || 'on-call-sre',
          rationale: feedback.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to record approval decision.');

      if (decision === 'SEND_BACK') {
        showToast(`Sent back — running live rev ${data.revision} re-investigation…`);
        await runInvestigation(
          result.package.incident_id,
          feedback.trim() || 'Reviewer requested deeper root-cause verification.',
        );
      } else {
        const updatedPkg = {
          ...result.package,
          revision: Number(data.revision ?? result.package.revision),
          human_gate: data.gate,
        };
        const statusText = gateLabel(decision);
        const updatedMd = result.markdown.replace(
          /- \*\*Human Gate Status:\*\* `[^`]+`/,
          `- **Human Gate Status:** \`${statusText}\` (Reviewer: ${data.gate.reviewer})`,
        );
        setResult({
          ...result,
          package: updatedPkg,
          auditLog: (data.auditLog ?? []) as AuditLogEntry[],
          markdown: updatedMd,
        });
        showToast(`Recorded ${statusText} by ${data.gate.reviewer}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Approval transition failed.');
    } finally {
      setSubmittingGate(false);
    }
  }

  async function handleDeleteBundle(id: string) {
    if (!id) return;
    await fetch(`/api/incidents/${encodeURIComponent(id)}`, { method: 'DELETE' });
    const list = await refreshIncidents();
    if (result?.package.incident_id === id) setResult(null);
    setSelectedIncident(list[0]?.id ?? '');
    showToast(`Removed bundle ${id}`);
  }

  async function handleCopyEvidenceRef(evidenceId: string, sourcePath: string, hash?: string) {
    const token = hash ? `[${evidenceId}: ${sourcePath} · sha256:${hash.slice(0, 10)}]` : `[${evidenceId}: ${sourcePath}]`;
    await navigator.clipboard.writeText(token);
    setCopiedId(evidenceId);
    showToast(`Copied citation ${evidenceId}`);
    setTimeout(() => setCopiedId((cur) => (cur === evidenceId ? null : cur)), 1500);
  }

  function handleExport(key: ExportKey) {
    if (!result || !pkg) return;
    if (key === 'json') {
      downloadFile(`${pkg.incident_id}_approval_package.json`, JSON.stringify(pkg, null, 2), 'application/json');
    } else if (key === 'md') {
      downloadFile(`${pkg.incident_id}_approval_package.md`, result.markdown, 'text/markdown');
    } else if (key === 'trace') {
      downloadFile(`${pkg.incident_id}_reasoning_trace.jsonl`, result.jsonl, 'application/x-ndjson');
    } else {
      downloadFile(`${pkg.incident_id}_usage_declaration.json`, JSON.stringify(result.usage, null, 2), 'application/json');
    }
    setDownloadedKey(key);
    showToast(`Downloaded ${key.toUpperCase()}`);
    setTimeout(() => setDownloadedKey((cur) => (cur === key ? null : cur)), 1800);
  }

  async function handleBundleIngested(newId: string) {
    await refreshIncidents();
    setSelectedIncident(newId);
    setView('command');
    await runInvestigation(newId);
  }

  const handleSelectEvidenceFromCanvas = useCallback((eid: string) => {
    setFocusedEvidenceId(eid);
    document.getElementById(`evidence-card-${eid}`)?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }, []);

  const handleReplayTimeChange = useCallback((ms: number | null) => {
    setReplayTimeMs(ms);
  }, []);

  const pkg = result?.package;
  const usage = result?.usage;

  const navItems: Array<{ id: NavView; label: string; icon: typeof Activity }> = [
    { id: 'command', label: 'Topology', icon: Activity },
    { id: 'security', label: 'Security', icon: ShieldCheck },
    { id: 'trace', label: 'Trace & Audit', icon: CheckCircle2 },
    { id: 'repo', label: 'Python Repo', icon: FileCode2 },
    { id: 'docs', label: 'Design Doc', icon: BookOpen },
  ];

  const activeIncidentMeta = incidents.find((i) => i.id === selectedIncident);

  return (
    <div className="min-h-screen flex flex-col relative text-[#F4F1EA]">
      <div className="film-grain" aria-hidden="true" />

      {/* Slim Matte Instrument Header Rail */}
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-[#090B0C]/90 backdrop-blur-xl">
        <div className="px-4 lg:px-5 h-[52px] flex items-center justify-between gap-3">
          <div className="flex items-center gap-4 min-w-0 shrink-0">
            {/* Sharp Geometric Emblem */}
            <div className="flex items-center gap-2 shrink-0">
              <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
                <path d="M3 4L13 8L3 12" fill="none" stroke="rgba(244,241,234,0.45)" strokeWidth="1.2" />
                <rect x="1.5" y="2.5" width="3" height="3" fill="#E54814" />
                <rect x="11.5" y="6.5" width="3" height="3" fill="#14F195" />
                <rect x="1.5" y="10.5" width="3" height="3" fill="#F4F1EA" />
              </svg>
              <span className="font-display text-[15px] font-semibold tracking-[-0.02em] text-[#F4F1EA]">
                DAGnosis
              </span>
            </div>

            <nav className="hidden lg:flex items-center gap-0.5" aria-label="Workspace views">
              {navItems.map((item) => {
                const Icon = item.icon;
                const active = view === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setView(item.id)}
                    className={`inline-flex items-center gap-1.5 px-2 py-1 text-[11px] font-mono rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-white/[0.08] text-[#F4F1EA]'
                        : 'text-[#8A9099] hover:text-[#F4F1EA] hover:bg-white/[0.04]'
                    }`}
                  >
                    <Icon className="w-3 h-3" />
                    {item.label}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Live Gemini Connection Status */}
            <div
              className="hidden xl:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border border-white/[0.08] font-mono text-[10px] tracking-[0.06em] uppercase text-[#8A9099] whitespace-nowrap shrink-0"
              title={
                geminiConfigured === null
                  ? 'Checking live Gemini status'
                  : geminiConfigured
                    ? `Connected to live ${usage?.model_version ?? modelName}`
                    : 'GEMINI_API_KEY missing in Secrets'
              }
            >
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  geminiConfigured ? 'bg-[#14F195]' : 'bg-[#E54814]'
                }`}
              />
              {geminiConfigured === null
                ? 'Checking…'
                : geminiConfigured
                  ? `Live · ${(usage?.model_version ?? modelName).replace(/^gemini-/, '')}`
                  : 'Key Missing'}
            </div>

            {incidents.length > 0 && (
              <div className="flex items-center gap-1 shrink-0">
                <label className="sr-only" htmlFor="incident-selector">Select ingested bundle</label>
                <select
                  id="incident-selector"
                  value={selectedIncident}
                  onChange={(e) => {
                    const id = e.target.value;
                    setSelectedIncident(id);
                    setResult(null);
                    setActiveStage(0);
                    setView('command');
                  }}
                  className="rounded-[4px] border border-white/[0.12] bg-[#101214] px-2.5 py-1.5 font-mono text-[11px] text-[#F4F1EA] focus:outline-none focus:border-white/30 cursor-pointer max-w-[210px]"
                >
                  {incidents.map((inc) => (
                    <option key={inc.id} value={inc.id} className="bg-[#101214]">
                      {inc.id} ({inc.fileCount}f)
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={() => void handleDeleteBundle(selectedIncident)}
                  aria-label="Remove selected incident bundle"
                  className="p-1.5 rounded-[4px] border border-white/[0.1] text-[#8A9099] hover:text-[#E54814] hover:border-[#E54814]/40 cursor-pointer"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            <button
              type="button"
              onClick={() => setIngestOpen(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-mono rounded-[4px] border border-white/[0.12] text-[#F4F1EA] hover:border-white/25 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Upload className="w-3 h-3 text-[#14F195]" />
              Ingest Bundle
            </button>

            {usage && (
              <div className="hidden 2xl:block font-mono tabular-nums text-[10px] text-[#8A9099] px-1.5">
                {usage.total_tokens} tok · {usage.tool_call_count} tools
              </div>
            )}

            <button
              type="button"
              onClick={() => void runInvestigation(selectedIncident)}
              disabled={loading || !selectedIncident}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[11px] font-mono uppercase tracking-[0.1em] font-semibold text-[#F4F1EA] bg-[#E54814] rounded-[4px] hover:bg-[#F0521E] disabled:opacity-40 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3 h-3" />
              {loading ? 'Running…' : 'Run Investigation'}
            </button>
          </div>
        </div>

        {/* Mobile Nav */}
        <div className="md:hidden px-4 pb-2 flex items-center gap-1 overflow-x-auto">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setView(item.id)}
              className={`px-2.5 py-1 text-[11px] font-mono rounded-[4px] whitespace-nowrap cursor-pointer ${
                view === item.id ? 'bg-white/[0.08] text-[#F4F1EA]' : 'text-[#8A9099]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 w-full max-w-[1680px] mx-auto px-4 lg:px-6 py-5 space-y-5">
        {error && (
          <div className="border border-[#E54814]/45 bg-[#E54814]/10 text-[#FFD0C0] rounded-[5px] px-4 py-3 text-xs flex items-center justify-between gap-4">
            <span>{error}</span>
            <button type="button" onClick={() => setError(null)} className="font-mono underline shrink-0 cursor-pointer">
              Dismiss
            </button>
          </div>
        )}

        {view === 'repo' && <RepoExplorer />}
        {view === 'docs' && <DesignDocView />}
        {view === 'security' &&
          (result ? (
            <SecuritySandbox artifacts={result.artifacts} incidentId={selectedIncident} />
          ) : (
            <div className="arch-panel rounded-[6px] p-12 text-center space-y-3">
              <div className="micro-label text-[#8A9099]">No Active Investigation</div>
              <p className="text-sm text-[#F4F1EA]/80">
                Ingest an incident bundle and run a live Gemini investigation to inspect per-artifact redaction and quarantine logs.
              </p>
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-[11px] font-mono uppercase tracking-[0.1em] font-semibold text-[#F4F1EA] bg-[#E54814] rounded-[4px] hover:bg-[#F0521E] cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" /> Ingest Bundle
              </button>
            </div>
          ))}
        {view === 'trace' &&
          (result ? (
            <TraceUsageView trace={result.trace} usage={result.usage} jsonl={result.jsonl} auditLog={result.auditLog} />
          ) : (
            <div className="arch-panel rounded-[6px] p-12 text-center space-y-3">
              <div className="micro-label text-[#8A9099]">No Reasoning Trace Yet</div>
              <p className="text-sm text-[#F4F1EA]/80">
                Run a live investigation against an uploaded bundle to generate real token counts, reasoning trace JSONL, and audit records.
              </p>
            </div>
          ))}

        {view === 'command' && !pkg && !loading && (
          <div className="arch-panel rounded-[6px] drafting-surface min-h-[560px] flex flex-col items-center justify-center px-6 py-16 text-center space-y-6">
            <div className="space-y-3 max-w-xl">
              <div className="micro-label text-[#8A9099]">
                Read-Only Zero-Trust · Live Gemini Multi-Pass
              </div>
              <h1 className="font-display text-3xl sm:text-[40px] font-semibold tracking-[-0.035em] leading-[1.06] text-[#F4F1EA]">
                {selectedIncident
                  ? `Bundle "${selectedIncident}" ready for analysis`
                  : 'Ingest telemetry to begin forensic triage'}
              </h1>
              <p className="text-sm text-[#8A9099] leading-relaxed">
                {selectedIncident
                  ? `${activeIncidentMeta?.fileCount ?? 0} uploaded artifact(s) waiting. Execute a live 2-pass Gemini investigation with secret masking, prompt-injection quarantine, causal DAG ranking, and adversarial critic falsification.`
                  : 'Zero pre-baked samples, zero offline mocks. Upload real logs, metrics, pipeline DAGs, SQL/schema diffs, commits, tickets, or a .zip incident archive to run live causal diagnosis.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-[11px] font-mono uppercase tracking-[0.12em] font-semibold text-[#F4F1EA] bg-[#E54814] rounded-[4px] hover:bg-[#F0521E] cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                Ingest Incident Bundle
              </button>
              {selectedIncident && (
                <button
                  type="button"
                  onClick={() => void runInvestigation(selectedIncident)}
                  className="inline-flex items-center gap-2 px-5 py-2.5 text-[11px] font-mono uppercase tracking-[0.12em] text-[#F4F1EA] border border-white/[0.16] rounded-[4px] hover:border-white/35 cursor-pointer"
                >
                  <Play className="w-3.5 h-3.5 text-[#14F195]" />
                  Run Investigation
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2 pt-4 font-mono text-[10px] tracking-[0.1em] uppercase text-[#5B616A]">
              <span>.log .jsonl .json .csv</span>
              <span>.sql .diff .patch</span>
              <span>.yaml .md .zip</span>
              <span>Read-only gateway</span>
            </div>
          </div>
        )}

        {view === 'command' && loading && !pkg && (
          <div className="arch-panel rounded-[6px] drafting-surface min-h-[560px] flex flex-col items-center justify-center gap-4 text-center px-6">
            <span className="w-7 h-7 rounded-full border border-white/20 border-t-[#14F195] animate-spin" />
            <div className="space-y-1">
              <div className="micro-label text-[#14F195]">
                Stage 0{Math.max(1, activeStage)} · {STAGES[Math.max(0, activeStage - 1)]}
              </div>
              <p className="text-xs text-[#8A9099]">
                Sanitizing secrets, building causal graph, and running live 2-pass Gemini reasoning…
              </p>
            </div>
          </div>
        )}

        {view === 'command' && pkg && result && (
          <div className="grid grid-cols-1 xl:grid-cols-[1fr_400px] gap-5 items-start">
            {/* LEFT / CENTER: Matte Architectural Topology Stage */}
            <div className="space-y-4 min-w-0">
              <div className="flex flex-wrap items-end justify-between gap-4">
                <div className="space-y-1.5 max-w-3xl">
                  <div className="flex flex-wrap items-center gap-2.5 micro-label">
                    <span className="text-[#14F195]">{pkg.incident_id}</span>
                    <span className="text-white/20">/</span>
                    <span className={pkg.classification.severity === 'P0' || pkg.classification.severity === 'P1' ? 'text-[#E54814]' : 'text-[#D99B26]'}>
                      {pkg.classification.severity}
                    </span>
                    <span className="text-white/20">/</span>
                    <span className="text-[#8A9099]">{pkg.classification.failure_domain}</span>
                    <span className="text-white/20">/</span>
                    <span className="text-[#F4F1EA]/70">REV {pkg.revision}</span>
                  </div>
                  <h1 className="font-display text-2xl sm:text-[32px] font-semibold tracking-[-0.03em] leading-[1.08] text-[#F4F1EA]">
                    {activeIncidentMeta?.title ?? pkg.incident_id}
                  </h1>
                </div>

                <div className="flex items-center gap-2 micro-label overflow-x-auto pb-1" aria-label="Investigation stages">
                  {STAGES.map((stage, idx) => (
                    <div key={stage} className="flex items-center gap-2 whitespace-nowrap">
                      <span className={activeStage > idx ? 'text-[#14F195]' : 'text-[#5B616A]'}>
                        0{idx + 1} {stage}
                      </span>
                      {idx < STAGES.length - 1 && <span className="text-white/15">/</span>}
                    </div>
                  ))}
                </div>
              </div>

              {pkg.security_audit.prompt_injections_quarantined > 0 && (
                <div className="rounded-[5px] border border-[#E54814]/40 bg-[#E54814]/[0.08] px-4 py-3 flex items-start gap-3 text-xs">
                  <ShieldAlert className="w-4 h-4 text-[#E54814] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-mono text-[10.5px] uppercase tracking-[0.1em] font-semibold text-[#F08A66]">
                      Prompt-Injection Quarantine Active ({pkg.security_audit.flagged_evidence_ids.join(', ')})
                    </div>
                    <p className="text-[#F4F1EA]/80 mt-0.5 leading-relaxed">
                      Directive-like text inside uploaded artifacts was neutralized inside &lt;&lt;&lt;UNTRUSTED_DATA&gt;&gt;&gt; wrappers and excluded from reasoning control flow.
                    </p>
                  </div>
                </div>
              )}

              {pkg.diagnosis.status === 'INSUFFICIENT_EVIDENCE' && (
                <div className="rounded-[5px] border border-[#D99B26]/40 bg-[#D99B26]/[0.08] px-4 py-3 flex items-start gap-3 text-xs">
                  <AlertTriangle className="w-4 h-4 text-[#D99B26] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-mono text-[10.5px] uppercase tracking-[0.1em] font-semibold text-[#D99B26]">
                      Epistemic Honesty Gate: INSUFFICIENT_EVIDENCE
                    </div>
                    <p className="text-[#F4F1EA]/80 mt-0.5 leading-relaxed">
                      Required telemetry is absent from this bundle. Confidence is capped at{' '}
                      <span className="font-mono text-[#D99B26]">{pkg.diagnosis.confidence.toFixed(2)}</span> until the listed artifacts are provided.
                    </p>
                  </div>
                </div>
              )}

              {/* Architectural Causal Topology Stage */}
              <div className="arch-panel rounded-[6px] overflow-hidden">
                <SpatialTopologyCanvas
                  nodes={pkg.causal_graph_nodes}
                  edges={pkg.causal_graph_edges}
                  decoyAlerts={pkg.diagnosis.decoy_symptoms_eliminated}
                  replayTimeMs={replayTimeMs}
                  onSelectEvidence={handleSelectEvidenceFromCanvas}
                />
              </div>

              {/* Precision Ruler + Observe Telemetry Row */}
              <div className="grid grid-cols-1 lg:grid-cols-[1.3fr_0.7fr] gap-4 items-stretch">
                <BitemporalTimeline
                  nodes={pkg.causal_graph_nodes}
                  onReplayTimeChange={handleReplayTimeChange}
                />

                <div className="arch-panel rounded-[6px] p-4 flex flex-col justify-between gap-3">
                  <div className="flex items-center justify-between">
                    <span className="micro-label text-[#8A9099]">Observe & Detect</span>
                    <span className="micro-label text-[#14F195]">
                      {pkg.classification.is_genuine_incident ? 'Genuine Fault' : 'False Alarm'}
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-3 py-2 border-y border-white/[0.07]">
                    <div>
                      <div className="micro-label text-[#8A9099]">Anomaly</div>
                      <div className="font-display text-2xl font-semibold tabular-nums text-[#F4F1EA] mt-1">
                        {pkg.classification.baseline_anomaly_score.toFixed(2)}
                      </div>
                    </div>
                    <div>
                      <div className="micro-label text-[#8A9099]">Masked</div>
                      <div className="font-display text-2xl font-semibold tabular-nums text-[#14F195] mt-1">
                        {pkg.security_audit.total_secrets_redacted}
                      </div>
                    </div>
                    <div>
                      <div className="micro-label text-[#8A9099]">Injections</div>
                      <div
                        className={`font-display text-2xl font-semibold tabular-nums mt-1 ${
                          pkg.security_audit.prompt_injections_quarantined > 0
                            ? 'text-[#E54814]'
                            : 'text-[#F4F1EA]'
                        }`}
                      >
                        {pkg.security_audit.prompt_injections_quarantined}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center justify-between font-mono text-[10px] text-[#8A9099]">
                    <span>
                      {usage?.model_name} · {usage?.total_tokens ?? 0} tok
                    </span>
                    <span>{usage?.total_latency_ms ?? 0} ms</span>
                  </div>
                </div>
              </div>

              <DiffViewer artifacts={result.artifacts} />

              {/* Advisory Remediation Plan */}
              <div className="arch-panel rounded-[6px] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="micro-label text-[#8A9099]">Read-Only Advisory</div>
                    <h2 className="font-display text-base font-semibold text-[#F4F1EA] mt-0.5">
                      Remediation & Rollback Plan
                    </h2>
                  </div>
                  <span className="font-mono text-[10px] uppercase tracking-[0.12em] text-[#D99B26] border border-[#D99B26]/35 px-2 py-0.5 rounded-[3px]">
                    Risk: {pkg.remediation.risk_level}
                  </span>
                </div>
                <p className="text-xs text-[#8A9099]">{pkg.remediation.blast_radius}</p>
                <ol className="space-y-2">
                  {pkg.remediation.steps.map((step) => (
                    <li
                      key={step.order}
                      className="arch-surface rounded-[4px] px-3.5 py-2.5 flex items-start gap-3 text-xs"
                    >
                      <span className="font-mono text-[#14F195] mt-0.5">
                        {String(step.order).padStart(2, '0')}
                      </span>
                      <div>
                        <div className="text-[#F4F1EA]">{step.action}</div>
                        <div className="font-mono text-[10px] text-[#8A9099] mt-0.5">
                          {step.owner_role} · ~{step.estimated_minutes}m ·{' '}
                          {step.reversible ? 'Reversible' : 'Manual rollback'}
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
                <div className="pt-3 border-t border-white/[0.07] text-xs text-[#8A9099]">
                  <span className="micro-label text-[#F4F1EA] mr-2">Rollback</span>
                  {pkg.remediation.rollback_plan}
                </div>
              </div>
            </div>

            {/* RIGHT: Tall Frosted Obsidian Glass Inspector */}
            <aside className="arch-panel rounded-[6px] xl:sticky xl:top-[68px] xl:max-h-[calc(100vh-5.5rem)] flex flex-col overflow-hidden">
              <div className="flex-1 overflow-y-auto p-4 space-y-5">
                <ConfidenceArcGauge
                  confidence={pkg.diagnosis.confidence}
                  status={pkg.diagnosis.status}
                />

                <div className="space-y-2 pb-4 border-b border-white/[0.08]">
                  <div className="micro-label text-[#8A9099]">Root Cause Verdict</div>
                  <p className="text-[13px] text-[#F4F1EA]/92 leading-relaxed">
                    {pkg.diagnosis.root_cause}
                  </p>
                  <p className="text-[11px] text-[#8A9099] leading-relaxed">
                    {pkg.diagnosis.confidence_calibration_notes}
                  </p>
                  {pkg.diagnosis.decoy_symptoms_eliminated.length > 0 && (
                    <div className="font-mono text-[10.5px] text-[#D99B26] pt-1">
                      Decoys eliminated: {pkg.diagnosis.decoy_symptoms_eliminated.join(', ')}
                    </div>
                  )}
                </div>

                {/* Adversarial Critic Verdicts */}
                <div className="space-y-2.5">
                  <div className="micro-label text-[#8A9099]">Adversarial Critic Verdicts</div>
                  <div className="space-y-2">
                    {pkg.hypotheses.map((hyp) => {
                      const survived = hyp.critic_verdict === 'SURVIVED';
                      const falsified = hyp.critic_verdict === 'FALSIFIED';
                      return (
                        <div
                          key={hyp.hypothesis_id}
                          className="rounded-[4px] p-3 text-xs border border-white/[0.08] bg-white/[0.02]"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-[10px] text-[#8A9099]">
                              {hyp.hypothesis_id}
                            </span>
                            <span
                              className={`font-mono text-[9.5px] uppercase tracking-[0.1em] font-medium ${
                                survived
                                  ? 'text-[#14F195]'
                                  : falsified
                                    ? 'text-[#8A9099]'
                                    : 'text-[#D99B26]'
                              }`}
                            >
                              {hyp.critic_verdict} · {hyp.revised_confidence.toFixed(2)}
                            </span>
                          </div>
                          <div
                            className={`font-medium mt-1 ${
                              falsified ? 'text-[#8A9099] line-through' : 'text-[#F4F1EA]'
                            }`}
                          >
                            {hyp.title}
                          </div>
                          <p className="text-[11px] text-[#8A9099] mt-1 leading-relaxed">
                            {hyp.critic_notes}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Missing Evidence Ledger */}
                {pkg.diagnosis.missing_evidence.length > 0 && (
                  <div className="space-y-2 pt-3 border-t border-white/[0.08]">
                    <div className="micro-label text-[#D99B26]">Missing Evidence Ledger</div>
                    <div className="space-y-2">
                      {pkg.diagnosis.missing_evidence.map((item, idx) => (
                        <div
                          key={`${item.artifact_name}-${idx}`}
                          className="rounded-[4px] border border-[#D99B26]/30 bg-[#D99B26]/[0.05] p-3 text-[11px] space-y-1"
                        >
                          <div className="font-mono font-semibold text-[#D99B26]">
                            {item.artifact_name}
                          </div>
                          <div className="text-[#F4F1EA]/80">{item.reason_needed}</div>
                          <div className="font-mono text-[10px] text-[#14F195]">
                            {item.how_to_collect_readonly}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Evidence Citations */}
                <div className="space-y-2 pt-3 border-t border-white/[0.08]">
                  <div className="flex items-center justify-between">
                    <span className="micro-label text-[#8A9099]">Evidence Citations</span>
                    <button
                      type="button"
                      onClick={() => setView('security')}
                      className="micro-label text-[#14F195] hover:underline cursor-pointer"
                    >
                      Audit →
                    </button>
                  </div>
                  <div className="space-y-1.5">
                    {pkg.diagnosis.supporting_evidence.map((ev) => {
                      const isFocused = focusedEvidenceId === ev.evidence_id;
                      return (
                        <details
                          key={ev.evidence_id}
                          id={`evidence-card-${ev.evidence_id}`}
                          open={isFocused || undefined}
                          className={`rounded-[4px] border bg-[#090B0C]/70 transition-colors ${
                            isFocused ? 'border-[#14F195]/55' : 'border-white/[0.08] hover:border-white/20'
                          }`}
                        >
                          <summary className="px-3 py-2 cursor-pointer list-none flex items-center justify-between gap-2 text-xs">
                            <span className="font-mono truncate text-[#F4F1EA]">
                              <span className="text-[#14F195] mr-2">{ev.evidence_id}</span>
                              {ev.source_path}
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.preventDefault();
                                void handleCopyEvidenceRef(ev.evidence_id, ev.source_path, ev.sha256_hash);
                              }}
                              aria-label={`Copy citation ${ev.evidence_id}`}
                              className="text-[#8A9099] hover:text-[#14F195] p-0.5 shrink-0 cursor-pointer"
                            >
                              {copiedId === ev.evidence_id ? (
                                <Check className="w-3.5 h-3.5 text-[#14F195]" />
                              ) : (
                                <Copy className="w-3.5 h-3.5" />
                              )}
                            </button>
                          </summary>
                          <div className="px-3 pb-2.5 space-y-1.5 border-t border-white/[0.06]">
                            <p className="text-[11px] text-[#8A9099] pt-2">{ev.claim}</p>
                            <div className="font-mono text-[9.5px] text-[#5B616A] truncate">
                              SHA-256: {ev.sha256_hash}
                            </div>
                            <pre className="p-2 rounded-[3px] bg-[#060708] border border-white/[0.06] font-mono text-[10px] text-[#14F195]/85 overflow-x-auto max-h-32 leading-relaxed">
                              {ev.masked_excerpt}
                            </pre>
                          </div>
                        </details>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Industrial Flat Tactile Approval Gate & Export Strip */}
              <div className="p-4 border-t border-white/[0.09] bg-[#0B0D0F]/95 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <div className="micro-label text-[#8A9099]">
                      Human Approval Gate · REV {pkg.revision}
                    </div>
                    {pkg.human_gate.decision_timestamp && (
                      <div className="font-mono text-[9px] text-[#5B616A] mt-0.5">
                        {pkg.human_gate.decision_timestamp}
                      </div>
                    )}
                  </div>
                  <span
                    data-testid="human-gate-status"
                    className={`font-mono text-[10px] font-semibold tracking-[0.12em] px-2 py-0.5 rounded-[3px] border ${
                      pkg.human_gate.status === 'APPROVE'
                        ? 'text-[#14F195] border-[#14F195]/45 bg-[#14F195]/10'
                        : pkg.human_gate.status === 'REJECT'
                          ? 'text-[#E54814] border-[#E54814]/45 bg-[#E54814]/10'
                          : pkg.human_gate.status === 'SEND_BACK'
                            ? 'text-[#D99B26] border-[#D99B26]/45 bg-[#D99B26]/10'
                            : 'text-[#8A9099] border-white/[0.14]'
                    }`}
                  >
                    {gateLabel(pkg.human_gate.status)}
                  </span>
                </div>

                <input
                  type="text"
                  value={reviewer}
                  onChange={(e) => setReviewer(e.target.value)}
                  aria-label="Reviewer handle"
                  placeholder="Reviewer handle"
                  className="w-full rounded-[4px] border border-white/[0.1] bg-[#101214] px-3 py-1.5 font-mono text-[11px] text-[#F4F1EA] focus:outline-none focus:border-white/30"
                />
                <textarea
                  value={feedback}
                  onChange={(e) => setFeedback(e.target.value)}
                  rows={2}
                  aria-label="Decision rationale or re-investigation feedback"
                  placeholder="Rationale (on Send Back, triggers live Gemini re-investigation)"
                  className="w-full rounded-[4px] border border-white/[0.1] bg-[#101214] px-3 py-1.5 text-[11px] text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
                />

                <div className="space-y-1.5">
                  <button
                    type="button"
                    disabled={submittingGate || loading}
                    onClick={() => void handleGateDecision('APPROVE')}
                    className="w-full py-2 rounded-[4px] text-[11px] font-mono uppercase tracking-[0.14em] font-semibold text-[#F4F1EA] bg-[#E54814] hover:bg-[#F0521E] disabled:opacity-45 transition-colors cursor-pointer"
                  >
                    Approve
                  </button>
                  <div className="grid grid-cols-2 gap-1.5">
                    <button
                      type="button"
                      disabled={submittingGate || loading}
                      onClick={() => void handleGateDecision('REJECT')}
                      className="py-1.5 rounded-[4px] text-[10.5px] font-mono uppercase tracking-[0.1em] text-[#F4F1EA]/85 border border-white/[0.12] hover:border-white/25 disabled:opacity-45 cursor-pointer"
                    >
                      Reject
                    </button>
                    <button
                      type="button"
                      disabled={submittingGate || loading}
                      onClick={() => void handleGateDecision('SEND_BACK')}
                      className="py-1.5 rounded-[4px] text-[10.5px] font-mono uppercase tracking-[0.1em] text-[#D99B26] border border-[#D99B26]/35 hover:border-[#D99B26]/60 disabled:opacity-45 inline-flex items-center justify-center gap-1 cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Send Back
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-4 gap-1.5 pt-2 border-t border-white/[0.07]">
                  {(['json', 'md', 'trace', 'usage'] as ExportKey[]).map((key) => {
                    const done = downloadedKey === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        onClick={() => handleExport(key)}
                        className="py-1.5 rounded-[4px] border border-white/[0.09] hover:border-white/25 inline-flex items-center justify-center gap-1 font-mono text-[9.5px] uppercase text-[#8A9099] hover:text-[#F4F1EA] transition-colors cursor-pointer"
                      >
                        {done ? <Check className="w-3 h-3 text-[#14F195]" /> : <Download className="w-3 h-3" />}
                        {key}
                      </button>
                    );
                  })}
                </div>
              </div>
            </aside>
          </div>
        )}
      </main>

      {toast && (
        <div
          role="status"
          className="fixed bottom-5 left-5 z-50 arch-panel rounded-[4px] px-3.5 py-2 text-[11px] font-mono text-[#14F195]"
        >
          {toast}
        </div>
      )}

      <CustomIncidentModal
        open={ingestOpen}
        onClose={() => setIngestOpen(false)}
        onCreated={(id) => void handleBundleIngested(id)}
      />
    </div>
  );
}
