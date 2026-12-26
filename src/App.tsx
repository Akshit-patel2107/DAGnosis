import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BookOpen,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileCode2,
  Layers,
  Lock,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  Sparkles,
  Trash2,
  Upload,
} from 'lucide-react';
import { BitemporalTimeline } from './components/BitemporalTimeline';
import { ConfidenceArcGauge } from './components/ConfidenceArcGauge';
import { ConfigModal } from './components/ConfigModal';
import { CustomIncidentModal } from './components/CustomIncidentModal';
import { DesignDocView } from './components/DesignDocView';
import { DiffViewer } from './components/DiffViewer';
import { PlaybooksView } from './components/PlaybooksView';
import { RepoExplorer } from './components/RepoExplorer';
import { SecuritySandbox } from './components/SecuritySandbox';
import { SpatialTopologyCanvas } from './components/SpatialTopologyCanvas';
import { TraceUsageView } from './components/TraceUsageView';
import { renderModelConfigMarkdown, SUPPORTED_GEMINI_MODELS } from './lib/dagnosisEngine';
import { generateSyntheticIncidentBundle } from './lib/syntheticGenerator';
import type {
  AuditLogEntry,
  HumanDecision,
  IncidentSummary,
  InvestigationResponse,
} from './lib/types';

type NavView = 'command' | 'evidence' | 'trace' | 'playbooks' | 'security' | 'docs' | 'usage' | 'repo';
type ExportKey = 'json' | 'md' | 'html' | 'patch' | 'trace' | 'usage' | 'config';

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
  const [hasArchivedRealRun, setHasArchivedRealRun] = useState<boolean>(false);
  const [modelName, setModelName] = useState<string>(SUPPORTED_GEMINI_MODELS[0]);
  const [temperature, setTemperature] = useState<number>(0.1);
  const [seed, setSeed] = useState<number>(42);
  const [loading, setLoading] = useState(false);
  const [elapsedSec, setElapsedSec] = useState<number>(0);
  const [activeStage, setActiveStage] = useState<number>(0);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [result, setResult] = useState<InvestigationResponse | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [configOpen, setConfigOpen] = useState(false);

  const [replayTimeMs, setReplayTimeMs] = useState<number | null>(null);
  const [focusedEvidenceId, setFocusedEvidenceId] = useState<string | null>(null);

  const [reviewer, setReviewer] = useState('on-call-sre');
  const [feedback, setFeedback] = useState('');
  const [submittingGate, setSubmittingGate] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [downloadedKey, setDownloadedKey] = useState<ExportKey | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 3400);
  }, []);

  useEffect(() => {
    if (!loading) return;
    const t0 = performance.now();
    setElapsedSec(0);
    const id = setInterval(() => {
      setElapsedSec(Math.round(((performance.now() - t0) / 1000) * 10) / 10);
    }, 100);
    return () => clearInterval(id);
  }, [loading]);

  const refreshStatus = useCallback(async () => {
    const statusRes = await fetch('/api/status');
    const statusData = await statusRes.json();
    setGeminiConfigured(Boolean(statusData.geminiConfigured));
    setHasArchivedRealRun(Boolean(statusData.hasArchivedRealRun));
    if (typeof statusData.modelName === 'string' && SUPPORTED_GEMINI_MODELS.includes(statusData.modelName)) {
      setModelName(statusData.modelName);
    }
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
        const timer1 = setTimeout(() => setActiveStage(2), 550);
        const timer2 = setTimeout(() => setActiveStage(3), 1400);
        const timer3 = setTimeout(() => setActiveStage(4), 2400);
        const res = await fetch('/api/investigate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            incidentId,
            modelName,
            temperature,
            seed,
            feedback: feedbackText,
          }),
        });
        clearTimeout(timer1);
        clearTimeout(timer2);
        clearTimeout(timer3);
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data.error ?? `Live Gemini investigation failed (${res.status}).`);
        }
        setActiveStage(5);
        const typed = data as InvestigationResponse;
        setResult(typed);
        setHasArchivedRealRun(true);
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
    [modelName, seed, showToast, temperature],
  );

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [statusRes, list] = await Promise.all([fetch('/api/status'), refreshIncidents()]);
        const statusData = await statusRes.json();
        if (!active) return;
        setGeminiConfigured(Boolean(statusData.geminiConfigured));
        setHasArchivedRealRun(Boolean(statusData.hasArchivedRealRun));
        if (typeof statusData.modelName === 'string' && SUPPORTED_GEMINI_MODELS.includes(statusData.modelName)) {
          setModelName(statusData.modelName);
        }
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

  async function handleQuickSyntheticTest() {
    setError(null);
    try {
      const synth = generateSyntheticIncidentBundle(undefined, Date.now());
      const res = await fetch('/api/incidents/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          incidentId: synth.incidentId,
          title: synth.title,
          files: synth.files,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to create synthetic test bundle.');
      await refreshIncidents();
      setSelectedIncident(data.incidentId);
      setView('command');
      await runInvestigation(data.incidentId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Synthetic test failed.');
    }
  }

  async function handleLoadArchivedRealRun() {
    setError(null);
    try {
      const res = await fetch('/api/runs/latest');
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'No archived real run found.');
      const typed = data as InvestigationResponse;
      setResult(typed);
      setSelectedIncident(typed.package.incident_id);
      setActiveStage(5);
      setView('command');
      showToast(`Loaded archived real run (${typed.package.incident_id}) — NOT live inference`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load archived real run.');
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

  async function handleCopyEvidenceRef(evidenceId: string, sourcePath: string, hash?: string, line?: number | null) {
    const lineRef = line ? `:L${line}` : '';
    const token = hash
      ? `[${evidenceId}: ${sourcePath}${lineRef} · sha256:${hash.slice(0, 10)}]`
      : `[${evidenceId}: ${sourcePath}${lineRef}]`;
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
    } else if (key === 'html') {
      downloadFile(`${pkg.incident_id}_approval_package.html`, result.htmlReport, 'text/html');
    } else if (key === 'patch') {
      downloadFile(`${pkg.incident_id}_proposed_patch.diff`, result.proposedPatchDiff, 'text/plain');
    } else if (key === 'trace') {
      downloadFile(`${pkg.incident_id}_reasoning_trace.jsonl`, result.jsonl, 'application/x-ndjson');
    } else if (key === 'usage') {
      downloadFile(`${pkg.incident_id}_usage_declaration.json`, JSON.stringify(result.usage, null, 2), 'application/json');
    } else {
      downloadFile(`${pkg.incident_id}_MODEL_CONFIG.md`, renderModelConfigMarkdown(result.usage), 'text/markdown');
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
    { id: 'command', label: 'Topology Workbench', icon: Activity },
    { id: 'evidence', label: 'Evidence & Masking', icon: Lock },
    { id: 'trace', label: 'Critic & Trace', icon: CheckCircle2 },
    { id: 'playbooks', label: 'Playbook Registry', icon: Layers },
    { id: 'security', label: 'Security & Read-Only Audit', icon: ShieldCheck },
    { id: 'docs', label: 'Deliverables & Design Doc', icon: BookOpen },
    { id: 'usage', label: 'Usage Declaration', icon: Cpu },
    { id: 'repo', label: 'Source / README', icon: FileCode2 },
  ];

  const activeIncidentMeta = incidents.find((i) => i.id === selectedIncident);
  const budgetLatencyLabel = loading
    ? `${elapsedSec.toFixed(1)}s`
    : usage
      ? `${(usage.total_latency_ms / 1000).toFixed(1)}s`
      : '0.0s';

  return (
    <div className="min-h-screen flex flex-col relative text-[#F4F1EA]">
      <div className="film-grain" aria-hidden="true" />

      {/* Slim Matte Instrument Header Rail */}
      <header className="sticky top-0 z-40 border-b border-white/[0.08] bg-[#08090A]/92 backdrop-blur-xl">
        <div className="px-4 lg:px-5 h-[50px] flex items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0 shrink-0">
            <div className="flex items-center gap-2 shrink-0">
              <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true">
                <path d="M3 4L13 8L3 12" fill="none" stroke="rgba(244,241,234,0.45)" strokeWidth="1.2" />
                <rect x="1.5" y="2.5" width="3" height="3" fill="#FF4D00" />
                <rect x="11.5" y="6.5" width="3" height="3" fill="#14F195" />
                <rect x="1.5" y="10.5" width="3" height="3" fill="#F4F1EA" />
              </svg>
              <span className="font-display text-[15px] font-semibold tracking-[-0.02em] text-[#F4F1EA]">
                DAGnosis
              </span>
            </div>

            <span className="hidden sm:inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[4px] border border-[#14F195]/30 bg-[#14F195]/[0.06] font-mono text-[9.5px] tracking-[0.1em] uppercase text-[#14F195]">
              <Shield className="w-3 h-3" />
              READ-ONLY ZERO-TRUST
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {/* Live Budget Meter (Time / Tokens / Tools) */}
            <div
              className="hidden 2xl:inline-flex items-center gap-2 px-2.5 py-1 rounded-[4px] border border-white/[0.08] bg-[#101214] font-mono tabular-nums text-[10px] text-[#8A9099]"
              title="Time budget (<15m target), Gemini tokens, and read-only tool calls"
            >
              <span className={loading ? 'text-[#FFB020]' : 'text-[#F4F1EA]'}>{budgetLatencyLabel}</span>
              <span className="text-white/20">/</span>
              <span>{usage?.total_tokens ?? 0} tok</span>
              <span className="text-white/20">/</span>
              <span>{usage?.tool_call_count ?? 0} tools</span>
            </div>

            {/* Live Gemini Connection Indicator */}
            <button
              type="button"
              onClick={() => setConfigOpen(true)}
              className="hidden lg:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-[4px] border border-white/[0.1] hover:border-white/25 font-mono text-[10px] tracking-[0.06em] uppercase text-[#8A9099] whitespace-nowrap shrink-0 cursor-pointer"
              title="Configure Gemini model, seed, temperature, or session API key"
            >
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  geminiConfigured ? 'bg-[#14F195]' : 'bg-[#FF4D00]'
                }`}
              />
              {geminiConfigured === null
                ? 'Checking…'
                : geminiConfigured
                  ? `LIVE · GEMINI CONNECTED`
                  : 'API KEY REQUIRED'}
            </button>

            <label className="sr-only" htmlFor="model-selector">Gemini model</label>
            <select
              id="model-selector"
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
              className="hidden xl:block rounded-[4px] border border-white/[0.1] bg-[#101214] px-2 py-1 font-mono text-[10.5px] text-[#F4F1EA] focus:outline-none focus:border-white/30 cursor-pointer"
            >
              {SUPPORTED_GEMINI_MODELS.map((m) => (
                <option key={m} value={m} className="bg-[#101214]">
                  {m}
                </option>
              ))}
            </select>

            <button
              type="button"
              onClick={() => setConfigOpen(true)}
              aria-label="Open model and API key configuration"
              className="p-1.5 rounded-[4px] border border-white/[0.1] text-[#8A9099] hover:text-[#F4F1EA] hover:border-white/25 cursor-pointer"
            >
              <Sliders className="w-3.5 h-3.5" />
            </button>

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
                  className="rounded-[4px] border border-white/[0.12] bg-[#101214] px-2.5 py-1.5 font-mono text-[11px] text-[#F4F1EA] focus:outline-none focus:border-white/30 cursor-pointer max-w-[180px]"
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
                  className="p-1.5 rounded-[4px] border border-white/[0.1] text-[#8A9099] hover:text-[#FF2A55] hover:border-[#FF2A55]/40 cursor-pointer"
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
              New Bundle
            </button>

            <button
              type="button"
              onClick={() => void runInvestigation(selectedIncident)}
              disabled={loading || !selectedIncident}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-[11px] font-mono uppercase tracking-[0.1em] font-semibold text-[#F4F1EA] bg-[#FF4D00] rounded-[4px] hover:bg-[#FF6320] disabled:opacity-40 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3 h-3" />
              {loading ? 'Running…' : 'Run Investigation'}
            </button>
          </div>
        </div>

        {/* Workspace Navigation Rail */}
        <nav
          className="px-4 lg:px-5 h-[36px] border-t border-white/[0.06] flex items-center gap-1 overflow-x-auto"
          aria-label="Workspace views"
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = view === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setView(item.id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-[10.5px] font-mono rounded-[4px] transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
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
      </header>

      {/* Main Content */}
      <main className="flex-1 w-full max-w-[1680px] mx-auto px-4 lg:px-6 py-5 space-y-5">
        {error && (
          <div className="border border-[#FF4D00]/45 bg-[#FF4D00]/10 text-[#FFD0C0] rounded-[5px] px-4 py-3 text-xs flex flex-wrap items-center justify-between gap-4">
            <span>{error}</span>
            <div className="flex items-center gap-3 shrink-0">
              {selectedIncident && (
                <button
                  type="button"
                  onClick={() => void runInvestigation(selectedIncident)}
                  className="font-mono underline text-[#FFB020] cursor-pointer"
                >
                  Retry Live Investigation
                </button>
              )}
              {hasArchivedRealRun && (
                <button
                  type="button"
                  onClick={() => void handleLoadArchivedRealRun()}
                  className="font-mono underline text-[#14F195] cursor-pointer"
                >
                  Load Last Real Run Backup
                </button>
              )}
              {!geminiConfigured && (
                <button
                  type="button"
                  onClick={() => setConfigOpen(true)}
                  className="font-mono underline text-[#14F195] cursor-pointer"
                >
                  Configure Gemini Key
                </button>
              )}
              <button type="button" onClick={() => setError(null)} className="font-mono underline cursor-pointer">
                Dismiss
              </button>
            </div>
          </div>
        )}

        {view === 'repo' && <RepoExplorer />}
        {view === 'docs' && <DesignDocView />}
        {view === 'playbooks' && <PlaybooksView />}
        {(view === 'security' || view === 'evidence') && (
          <SecuritySandbox
            artifacts={result?.artifacts ?? []}
            incidentId={selectedIncident}
            pkg={pkg}
            usage={usage}
          />
        )}
        {(view === 'trace' || view === 'usage') &&
          (result ? (
            <TraceUsageView
              trace={result.trace}
              usage={result.usage}
              jsonl={result.jsonl}
              auditLog={result.auditLog}
              hypotheses={pkg?.hypotheses}
              citationVerification={pkg?.diagnosis.citation_verification}
              loopHistory={pkg?.diagnosis.loop_history}
            />
          ) : (
            <div className="arch-panel rounded-[6px] p-12 text-center space-y-3">
              <div className="micro-label text-[#8A9099]">No Active Reasoning Run</div>
              <p className="text-sm text-[#F4F1EA]/80">
                Load an unseen incident bundle or generate a synthetic test bundle and execute a live Gemini investigation to populate real token counts, loop-back records, citation checks, and traces.
              </p>
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-[11px] font-mono uppercase tracking-[0.1em] font-semibold text-[#F4F1EA] bg-[#FF4D00] rounded-[4px] hover:bg-[#FF6320] cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" /> Load Hidden Incident Bundle
              </button>
            </div>
          ))}

        {view === 'command' && !pkg && !loading && (
          <div className="arch-panel rounded-[6px] drafting-surface min-h-[560px] flex flex-col items-center justify-center px-6 py-16 text-center space-y-6">
            <div className="space-y-3 max-w-2xl">
              <div className="micro-label text-[#8A9099]">
                Read-Only Zero-Trust · Live Gemini Multi-Stage Pipeline
              </div>
              <h1 className="font-display text-3xl sm:text-[40px] font-semibold tracking-[-0.035em] leading-[1.06] text-[#F4F1EA]">
                {selectedIncident
                  ? `Bundle "${selectedIncident}" ready for live investigation`
                  : 'Load any hidden incident bundle to begin'}
              </h1>
              <p className="text-sm text-[#8A9099] leading-relaxed">
                {selectedIncident
                  ? `${activeIncidentMeta?.fileCount ?? 0} uploaded artifact(s) ready. Run live 5-stage Gemini reasoning with alert grouping, playbook matching, hypothesis loop-back, pre-LLM masking, prompt-injection quarantine, and Level 2 non-applied patch proposals.`
                  : 'Zero hardcoded fixtures, zero offline mock verdicts. Drop an unseen folder, multi-file bundle, or .zip archive — or generate a brand-new synthetic incident locally to prove dynamic generalization.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                onClick={() => setIngestOpen(true)}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-[11px] font-mono uppercase tracking-[0.12em] font-semibold text-[#F4F1EA] bg-[#FF4D00] rounded-[4px] hover:bg-[#FF6320] cursor-pointer"
              >
                <Upload className="w-3.5 h-3.5" />
                Load Hidden Incident Bundle
              </button>
              <button
                type="button"
                onClick={() => void handleQuickSyntheticTest()}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-[11px] font-mono uppercase tracking-[0.12em] text-[#FFB020] border border-[#FFB020]/35 rounded-[4px] hover:border-[#FFB020]/65 cursor-pointer"
              >
                <Sparkles className="w-3.5 h-3.5" />
                Generate &amp; Test Unseen Synthetic Incident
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
              {hasArchivedRealRun && (
                <button
                  type="button"
                  onClick={() => void handleLoadArchivedRealRun()}
                  className="inline-flex items-center gap-2 px-4 py-2.5 text-[11px] font-mono uppercase tracking-[0.1em] text-[#8A9099] border border-white/[0.12] rounded-[4px] hover:text-[#F4F1EA] hover:border-white/30 cursor-pointer"
                >
                  Load Archived Real Run
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-2 pt-4 font-mono text-[10px] tracking-[0.1em] uppercase text-[#5B616A]">
              <span>.log .jsonl .json .csv</span>
              <span>.sql .yaml .diff .patch .md</span>
              <span>10 Playbooks + OTHER_UNSEEN</span>
              <span>100% live @google/genai</span>
            </div>
          </div>
        )}

        {view === 'command' && loading && !pkg && (
          <div className="arch-panel rounded-[6px] drafting-surface min-h-[560px] flex flex-col items-center justify-center gap-5 text-center px-6">
            <span className="w-7 h-7 rounded-full border border-white/20 border-t-[#14F195] animate-spin" />
            <div className="space-y-2">
              <div className="micro-label text-[#14F195]">
                Stage 0{Math.max(1, activeStage)} · {STAGES[Math.max(0, activeStage - 1)]} · {elapsedSec.toFixed(1)}s
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2 micro-label">
                {STAGES.map((stage, idx) => (
                  <span key={stage} className={activeStage > idx ? 'text-[#14F195]' : 'text-[#5B616A]'}>
                    0{idx + 1} {stage}
                    {idx < STAGES.length - 1 ? ' →' : ''}
                  </span>
                ))}
              </div>
              <p className="text-xs text-[#8A9099] pt-1">
                Grouping alerts, masking secrets, matching domain playbook, and running live Gemini reasoning…
              </p>
            </div>
          </div>
        )}

        {view === 'command' && pkg && result && (
          <div className="grid grid-cols-1 xl:grid-cols-[1fr_415px] gap-5 items-start">
            {/* LEFT / CENTER: Matte Architectural Topology Stage */}
            <div className="space-y-4 min-w-0">
              {/* Security Audit Strip */}
              <div className="arch-surface rounded-[5px] px-4 py-2 flex flex-wrap items-center justify-between gap-2 font-mono text-[10.5px]">
                <span>
                  Secrets Masked: <strong className="text-[#14F195]">{pkg.security_audit.total_secrets_redacted}</strong>
                  <span className="text-white/20 mx-2">·</span>
                  Injections Quarantined: <strong className="text-[#FF4D00]">{pkg.security_audit.prompt_injections_quarantined}</strong>
                  <span className="text-white/20 mx-2">·</span>
                  Blocked Writes: <strong className="text-[#14F195]">{pkg.security_audit.blocked_write_attempts}</strong>
                </span>
                <span className="text-[#14F195] tracking-[0.1em] uppercase">
                  Read-Only: VERIFIED{result.isArchivedRealRun ? ' · ARCHIVED REAL RUN' : ''}
                </span>
              </div>

              <div className="flex flex-wrap items-end justify-between gap-4">
                <div className="space-y-1.5 max-w-3xl">
                  <div className="flex flex-wrap items-center gap-2 micro-label">
                    <span className="text-[#14F195]">{pkg.incident_id}</span>
                    <span className="text-white/20">/</span>
                    <span
                      className={
                        pkg.classification.severity === 'P0' || pkg.classification.severity === 'P1'
                          ? 'text-[#FF4D00]'
                          : 'text-[#FFB020]'
                      }
                    >
                      {pkg.classification.severity}
                    </span>
                    <span className="text-white/20">/</span>
                    <span className="text-[#8A9099]">{pkg.classification.failure_domain}</span>
                    <span className="text-white/20">/</span>
                    <span className="px-1.5 py-0.5 rounded-[3px] border border-[#14F195]/30 text-[#14F195]">
                      {pkg.classification.alert_grouping.correlated_alert_count} correlated alerts
                    </span>
                    <span className="px-1.5 py-0.5 rounded-[3px] border border-[#FF4D00]/35 text-[#FF7A45]">
                      1st affected: {pkg.classification.first_affected_component}
                    </span>
                  </div>
                  <h1 className="font-display text-2xl sm:text-[30px] font-semibold tracking-[-0.03em] leading-[1.08] text-[#F4F1EA]">
                    {activeIncidentMeta?.title ?? pkg.incident_id}
                  </h1>
                </div>

                {/* 5-stage kinetic stepper */}
                <div className="flex items-center gap-2 micro-label overflow-x-auto pb-1" aria-label="Investigation stages">
                  {STAGES.map((stage, idx) => (
                    <div key={stage} className="flex items-center gap-2 whitespace-nowrap">
                      <span className={activeStage > idx ? 'text-[#14F195]' : 'text-[#5B616A]'}>
                        0{idx + 1} {stage}
                      </span>
                      {idx < STAGES.length - 1 && <span className="text-white/15">→</span>}
                    </div>
                  ))}
                </div>
              </div>

              {/* One-Screen Human Summary Card */}
              <div className="arch-panel rounded-[6px] p-4 border-l-2 border-l-[#14F195] space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="micro-label text-[#14F195]">One-Screen Human Summary · Playbook: {pkg.playbook_used}</span>
                  <span className="font-mono text-[10.5px] text-[#F4F1EA]">
                    Confidence: <strong className="text-[#14F195]">{(pkg.one_screen_summary.confidence * 100).toFixed(0)}%</strong> ({pkg.one_screen_summary.status})
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs">
                  <div className="arch-surface rounded-[4px] p-2.5">
                    <span className="micro-label text-[#8A9099]">What broke: </span>
                    <span className="text-[#F4F1EA]">{pkg.one_screen_summary.what_broke}</span>
                  </div>
                  <div className="arch-surface rounded-[4px] p-2.5">
                    <span className="micro-label text-[#8A9099]">Where: </span>
                    <span className="font-mono text-[#14F195]">{pkg.one_screen_summary.where}</span>
                  </div>
                  <div className="arch-surface rounded-[4px] p-2.5">
                    <span className="micro-label text-[#8A9099]">Why: </span>
                    <span className="text-[#F4F1EA]/90">{pkg.one_screen_summary.why}</span>
                  </div>
                  <div className="arch-surface rounded-[4px] p-2.5">
                    <span className="micro-label text-[#8A9099]">What to change (Advisory): </span>
                    <span className="text-[#FFB020]">{pkg.one_screen_summary.what_to_change}</span>
                  </div>
                </div>
              </div>

              {/* Loop-Back Indicator Banner */}
              {pkg.diagnosis.loop_history.length > 0 && (
                <div className="rounded-[5px] border border-[#FFB020]/35 bg-[#FFB020]/[0.06] px-4 py-2.5 text-xs space-y-1">
                  {pkg.diagnosis.loop_history.map((lp) => (
                    <div key={lp.loop_id} className="font-mono text-[10.5px] text-[#FFB020]">
                      Loop #{lp.loop_id}: {lp.from_stage} → {lp.to_stage} — {lp.reason} ({lp.confidence_before.toFixed(2)} → {lp.confidence_after.toFixed(2)})
                    </div>
                  ))}
                </div>
              )}

              {pkg.security_audit.prompt_injections_quarantined > 0 && (
                <div className="rounded-[5px] border border-[#FF4D00]/40 bg-[#FF4D00]/[0.08] px-4 py-3 flex items-start gap-3 text-xs">
                  <ShieldAlert className="w-4 h-4 text-[#FF4D00] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-mono text-[10.5px] uppercase tracking-[0.1em] font-semibold text-[#FF7A45]">
                      Prompt-Injection Quarantine Active ({pkg.security_audit.flagged_evidence_ids.join(', ')})
                    </div>
                    <p className="text-[#F4F1EA]/80 mt-0.5 leading-relaxed">
                      Directive-like payloads inside uploaded artifacts were neutralized inside &lt;&lt;&lt;UNTRUSTED_DATA&gt;&gt;&gt; wrappers and blocked from execution.
                    </p>
                  </div>
                </div>
              )}

              {pkg.diagnosis.status === 'INSUFFICIENT_EVIDENCE' && (
                <div className="rounded-[5px] border border-[#FFB020]/40 bg-[#FFB020]/[0.08] px-4 py-3 flex items-start gap-3 text-xs">
                  <AlertTriangle className="w-4 h-4 text-[#FFB020] shrink-0 mt-0.5" />
                  <div>
                    <div className="font-mono text-[10.5px] uppercase tracking-[0.1em] font-semibold text-[#FFB020]">
                      Epistemic Honesty Guardrail: INSUFFICIENT_EVIDENCE
                    </div>
                    <p className="text-[#F4F1EA]/80 mt-0.5 leading-relaxed">
                      Required telemetry is missing or citations could not be fully verified. Confidence is capped at{' '}
                      <span className="font-mono text-[#FFB020]">{pkg.diagnosis.confidence.toFixed(2)}</span> until the listed artifacts are supplied.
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

              {/* Precision Ruler + Observe & Severity Justification Row */}
              <div className="grid grid-cols-1 lg:grid-cols-[1.2fr_0.8fr] gap-4 items-stretch">
                <BitemporalTimeline
                  nodes={pkg.causal_graph_nodes}
                  onReplayTimeChange={handleReplayTimeChange}
                />

                <div className="arch-panel rounded-[6px] p-4 flex flex-col justify-between gap-3 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="micro-label text-[#8A9099]">Observe &amp; Severity Justification</span>
                    <span className="micro-label text-[#14F195]">
                      {pkg.classification.is_genuine_incident ? 'Genuine Fault' : 'False Alarm'}
                    </span>
                  </div>

                  <div className="space-y-1.5 py-2 border-y border-white/[0.07]">
                    <div>
                      <span className="font-mono text-[10px] text-[#8A9099]">Business Impact: </span>
                      <span className="text-[#F4F1EA]/90">{pkg.classification.severity_justification.business_impact}</span>
                    </div>
                    <div>
                      <span className="font-mono text-[10px] text-[#8A9099]">SLA Breach: </span>
                      <span className="text-[#F4F1EA]/90">{pkg.classification.severity_justification.sla_breach}</span>
                    </div>
                    <div>
                      <span className="font-mono text-[10px] text-[#8A9099]">Downstream Spread: </span>
                      <span className="text-[#FFB020]">{pkg.classification.severity_justification.downstream_spread}</span>
                    </div>
                    <div className="font-mono text-[10px] text-[#8A9099] pt-1">
                      Metadata Check: {pkg.classification.false_alarm_evidence_cited}
                    </div>
                  </div>

                  <div className="flex items-center justify-between font-mono text-[10px] text-[#8A9099]">
                    <span>
                      Anomaly {pkg.classification.baseline_anomaly_score.toFixed(2)} · {usage?.total_tokens ?? 0} tok
                    </span>
                    <span>{usage?.total_latency_ms ?? 0} ms</span>
                  </div>
                </div>
              </div>

              <DiffViewer artifacts={result.artifacts} />

              {/* Full Level 2 Advisory Remediation & Non-Applied Patch Deck */}
              <div className="arch-panel rounded-[6px] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="micro-label text-[#8A9099]">Stage 5 · Advisory Only (Zero Mutations)</div>
                    <h2 className="font-display text-base font-semibold text-[#F4F1EA] mt-0.5">
                      Level 2 Remediation, Target &amp; Non-Applied Patch
                    </h2>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[10px] uppercase tracking-[0.1em] px-2 py-0.5 rounded-[3px] border border-[#FFB020]/40 text-[#FFB020]">
                      APPLIED: FALSE
                    </span>
                    <span
                      className={`font-mono text-[10px] uppercase tracking-[0.12em] px-2 py-0.5 rounded-[3px] border ${
                        pkg.remediation.risk_level === 'HIGH'
                          ? 'text-[#FF2A55] border-[#FF2A55]/40'
                          : pkg.remediation.risk_level === 'MEDIUM'
                            ? 'text-[#FFB020] border-[#FFB020]/40'
                            : 'text-[#14F195] border-[#14F195]/40'
                      }`}
                    >
                      Risk: {pkg.remediation.risk_level}
                    </span>
                  </div>
                </div>

                {/* Target + Non-Applied Patch Viewer */}
                <div className="arch-surface rounded-[4px] p-3.5 space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[10.5px] text-[#14F195]">
                      {pkg.remediation.target_repo} :: {pkg.remediation.target_file_or_config} ({pkg.remediation.target_line_or_key})
                    </span>
                    <span className="font-mono text-[10px] text-[#8A9099]">
                      Action: {pkg.remediation.recommended_action_type} · Owner: {pkg.remediation.approval_owner_role} · {pkg.remediation.reversible ? 'Reversible' : 'Manual Revert'}
                    </span>
                  </div>
                  <p className="text-[#F4F1EA] leading-relaxed">{pkg.remediation.proposed_action}</p>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between font-mono text-[9.5px] text-[#FFB020]">
                      <span>{pkg.remediation.proposed_patch.status}</span>
                      <span>proposed_patch.diff</span>
                    </div>
                    <pre className="p-3 rounded-[4px] bg-[#060708] border border-white/[0.08] font-mono text-[11px] text-[#14F195]/90 overflow-x-auto max-h-48">
                      {pkg.remediation.proposed_patch.diff_or_snippet}
                    </pre>
                  </div>
                  {pkg.remediation.quantified_impact && (
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-white/[0.06] font-mono text-[10px]">
                      <div>
                        <span className="text-[#8A9099]">Tables:</span>{' '}
                        <span className="text-[#F4F1EA]">{pkg.remediation.quantified_impact.tables.join(', ') || '—'}</span>
                      </div>
                      <div>
                        <span className="text-[#8A9099]">DAGs:</span>{' '}
                        <span className="text-[#F4F1EA]">{pkg.remediation.quantified_impact.dags.join(', ') || '—'}</span>
                      </div>
                      <div>
                        <span className="text-[#8A9099]">Services:</span>{' '}
                        <span className="text-[#F4F1EA]">{pkg.remediation.quantified_impact.services.join(', ') || '—'}</span>
                      </div>
                      <div>
                        <span className="text-[#8A9099]">Dashboards:</span>{' '}
                        <span className="text-[#F4F1EA]">{pkg.remediation.quantified_impact.dashboards.join(', ') || '—'}</span>
                      </div>
                    </div>
                  )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                  <div className="arch-surface rounded-[4px] p-3.5 space-y-1.5">
                    <div className="micro-label text-[#FFB020]">Risks &amp; Failure Modes</div>
                    <ul className="space-y-1 text-[#F4F1EA]/85">
                      {pkg.remediation.risks.map((r, i) => (
                        <li key={i}>• {r}</li>
                      ))}
                    </ul>
                  </div>
                  <div className="arch-surface rounded-[4px] p-3.5 space-y-1.5">
                    <div className="micro-label text-[#14F195]">Pre-Checks &amp; Validation Telemetry</div>
                    <ul className="space-y-1 text-[#F4F1EA]/85">
                      {pkg.remediation.pre_checks.slice(0, 2).map((p, i) => (
                        <li key={`pre-${i}`}>✓ {p}</li>
                      ))}
                      {pkg.remediation.validation_approach.map((v, i) => (
                        <li key={`val-${i}`} className="text-[#14F195]/90">→ {v}</li>
                      ))}
                    </ul>
                  </div>
                </div>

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

                <div className="pt-3 border-t border-white/[0.07] space-y-1.5 text-xs text-[#8A9099]">
                  <div>
                    <span className="micro-label text-[#F4F1EA] mr-2">Rollback Plan</span>
                    {pkg.remediation.rollback_plan}
                  </div>
                  {(pkg.remediation.rollback_triggers?.length ?? 0) > 0 && (
                    <div className="font-mono text-[10.5px] text-[#FFB020]">
                      Trigger Thresholds: {pkg.remediation.rollback_triggers.join(' · ')}
                    </div>
                  )}
                  {pkg.remediation.rollback_considerations.length > 0 && (
                    <div className="font-mono text-[10.5px] text-[#8A9099]">
                      Considerations: {pkg.remediation.rollback_considerations.join(' · ')}
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* RIGHT: Tall Frosted Obsidian Glass Cockpit Inspector */}
            <aside className="arch-panel rounded-[6px] xl:sticky xl:top-[96px] xl:max-h-[calc(100vh-7rem)] flex flex-col overflow-hidden">
              <div className="flex-1 overflow-y-auto p-4 space-y-5">
                <ConfidenceArcGauge
                  confidence={pkg.diagnosis.confidence}
                  status={pkg.diagnosis.status}
                />

                <div className="space-y-2 pb-4 border-b border-white/[0.08]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="micro-label text-[#8A9099]">Root Cause Verdict</span>
                    {pkg.diagnosis.citation_verification && (
                      <span className="font-mono text-[9.5px] text-[#14F195]">
                        {pkg.diagnosis.citation_verification.verified_count}/{pkg.diagnosis.citation_verification.total_submitted} cited verified
                      </span>
                    )}
                  </div>
                  <p className="text-[13px] text-[#F4F1EA]/92 leading-relaxed">
                    {pkg.diagnosis.root_cause}
                  </p>
                  <div className="text-[11px] text-[#8A9099] space-y-1 pt-1">
                    <div>
                      <span className="font-mono text-[#F4F1EA]/75">Symptom vs Cause: </span>
                      {pkg.diagnosis.root_cause_breakdown.symptom_vs_underlying_cause}
                    </div>
                  </div>
                  {(pkg.diagnosis.secondary_root_causes?.length ?? 0) > 0 && (
                    <div className="space-y-1 pt-1">
                      <div className="micro-label text-[#FFB020]">Hybrid / Contributing Causes</div>
                      {pkg.diagnosis.secondary_root_causes.map((src, idx) => (
                        <div key={idx} className="text-[11.5px] text-[#F4F1EA]/80">
                          • {src}
                        </div>
                      ))}
                    </div>
                  )}
                  <p className="text-[11px] text-[#8A9099] leading-relaxed">
                    {pkg.diagnosis.confidence_calibration_notes}
                  </p>
                  {pkg.diagnosis.decoy_symptoms_eliminated.length > 0 && (
                    <div className="font-mono text-[10.5px] text-[#FFB020] pt-1">
                      Decoys severed: {pkg.diagnosis.decoy_symptoms_eliminated.join(', ')}
                    </div>
                  )}
                </div>

                {/* Similar Past Incidents (source: past_incidents) */}
                {pkg.diagnosis.past_incidents_cited.length > 0 && (
                  <div className="space-y-2 pb-4 border-b border-white/[0.08]">
                    <div className="micro-label text-[#14F195]">Past Incidents Retrieved</div>
                    <div className="space-y-1.5">
                      {pkg.diagnosis.past_incidents_cited.map((p) => (
                        <div key={p.past_incident_id} className="rounded-[4px] border border-white/[0.08] bg-[#090B0C]/70 p-2.5 text-[11px]">
                          <div className="flex justify-between font-mono text-[10px]">
                            <span className="text-[#14F195]">{p.source} :: {p.file}</span>
                            <span className="text-[#8A9099]">sim {(p.similarity_score * 100).toFixed(0)}%</span>
                          </div>
                          <div className="text-[#F4F1EA]/80 mt-1">{p.excerpt}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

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
                                    ? 'text-[#FF2A55]'
                                    : 'text-[#FFB020]'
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
                    <div className="micro-label text-[#FFB020]">Missing Evidence Ledger</div>
                    <div className="space-y-2">
                      {pkg.diagnosis.missing_evidence.map((item, idx) => (
                        <div
                          key={`${item.artifact_name}-${idx}`}
                          className="rounded-[4px] border border-[#FFB020]/30 bg-[#FFB020]/[0.05] p-3 text-[11px] space-y-1"
                        >
                          <div className="font-mono font-semibold text-[#FFB020]">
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

                {/* Grounded Evidence Citations */}
                <div className="space-y-2 pt-3 border-t border-white/[0.08]">
                  <div className="flex items-center justify-between">
                    <span className="micro-label text-[#8A9099]">Evidence Citations</span>
                    <button
                      type="button"
                      onClick={() => setView('evidence')}
                      className="micro-label text-[#14F195] hover:underline cursor-pointer"
                    >
                      Masking Audit →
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
                              <span className="text-[#14F195] mr-1.5">{ev.evidence_id}</span>
                              {ev.source_path}
                              {ev.line_number ? <span className="text-[#8A9099] ml-1">:L{ev.line_number}</span> : null}
                            </span>
                            <button
                              type="button"
                              onClick={(e) => {
                                e.preventDefault();
                                void handleCopyEvidenceRef(ev.evidence_id, ev.source_path, ev.sha256_hash, ev.line_number);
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
                            {ev.timestamp && (
                              <div className="font-mono text-[9.5px] text-[#14F195]/80">
                                Timestamp (UTC): {ev.timestamp}
                              </div>
                            )}
                            {ev.repair_note && (
                              <div className="font-mono text-[9.5px] text-[#FFB020]">{ev.repair_note}</div>
                            )}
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

              {/* Industrial Flat Tactile Approval Gate & Export Dock */}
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
                          ? 'text-[#FF2A55] border-[#FF2A55]/45 bg-[#FF2A55]/10'
                          : pkg.human_gate.status === 'SEND_BACK'
                            ? 'text-[#FFB020] border-[#FFB020]/45 bg-[#FFB020]/10'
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
                  placeholder="Rationale (Send Back re-runs live Gemini rev 2+)"
                  className="w-full rounded-[4px] border border-white/[0.1] bg-[#101214] px-3 py-1.5 text-[11px] text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
                />

                <div className="space-y-1.5">
                  <button
                    type="button"
                    disabled={submittingGate || loading}
                    onClick={() => void handleGateDecision('APPROVE')}
                    className="w-full py-2 rounded-[4px] text-[11px] font-mono uppercase tracking-[0.14em] font-semibold text-[#F4F1EA] bg-[#FF4D00] hover:bg-[#FF6320] disabled:opacity-45 transition-colors cursor-pointer"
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
                      className="py-1.5 rounded-[4px] text-[10.5px] font-mono uppercase tracking-[0.1em] text-[#FFB020] border border-[#FFB020]/35 hover:border-[#FFB020]/60 disabled:opacity-45 inline-flex items-center justify-center gap-1 cursor-pointer"
                    >
                      <RotateCcw className="w-3 h-3" />
                      Send Back
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-4 gap-1 pt-2 border-t border-white/[0.07]">
                  {(['json', 'md', 'html', 'patch', 'trace', 'usage', 'config'] as ExportKey[]).map((key) => {
                    const done = downloadedKey === key;
                    return (
                      <button
                        key={key}
                        type="button"
                        onClick={() => handleExport(key)}
                        className="py-1.5 rounded-[4px] border border-white/[0.09] hover:border-white/25 inline-flex items-center justify-center gap-1 font-mono text-[9px] uppercase text-[#8A9099] hover:text-[#F4F1EA] transition-colors cursor-pointer"
                      >
                        {done ? <Check className="w-2.5 h-2.5 text-[#14F195]" /> : <Download className="w-2.5 h-2.5" />}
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

      <ConfigModal
        open={configOpen}
        onClose={() => setConfigOpen(false)}
        modelName={modelName}
        onChangeModel={setModelName}
        temperature={temperature}
        onChangeTemperature={setTemperature}
        seed={seed}
        onChangeSeed={setSeed}
        geminiConfigured={geminiConfigured}
        onKeyUpdated={refreshStatus}
      />
    </div>
  );
}
