import { useRef, useState } from 'react';
import { FileText, FolderOpen, Sparkles, Upload, X } from 'lucide-react';
import {
  generateSyntheticIncidentBundle,
  type SyntheticScenarioKind,
} from '../lib/syntheticGenerator';

interface CustomIncidentModalProps {
  open: boolean;
  onClose: () => void;
  onCreated: (incidentId: string) => void;
}

interface PendingFile {
  name: string;
  content: string;
  size: number;
}

const SUPPORTED_EXT_RE = /\.(log|txt|jsonl|json|csv|yaml|yml|sql|diff|patch|md)$/i;

export function CustomIncidentModal({ open, onClose, onCreated }: CustomIncidentModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);
  const [tab, setTab] = useState<'upload' | 'paste' | 'synthetic'>('upload');
  const [incidentId, setIncidentId] = useState('');
  const [title, setTitle] = useState('');
  const [files, setFiles] = useState<PendingFile[]>([]);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);

  const [pasteName, setPasteName] = useState('telemetry.log');
  const [pasteContent, setPasteContent] = useState('');
  const [synthScenario, setSynthScenario] = useState<SyntheticScenarioKind | 'RANDOM'>('RANDOM');

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  async function ingestPickedFiles(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    setError(null);
    const picked = Array.from(fileList);
    const archive = picked.find((f) => f.name.toLowerCase().endsWith('.zip'));
    if (archive) {
      setZipFile(archive);
      setFiles([]);
      if (!incidentId) {
        setIncidentId(archive.name.replace(/\.zip$/i, '').replace(/[^a-zA-Z0-9_-]/g, '_').toLowerCase());
      }
      return;
    }

    setZipFile(null);
    const loaded: PendingFile[] = [];
    for (const file of picked) {
      if (loaded.length >= 32) break;
      if (!SUPPORTED_EXT_RE.test(file.name)) continue;
      const content = await file.text();
      loaded.push({ name: file.name, content: content.slice(0, 160_000), size: file.size });
    }
    if (loaded.length === 0) {
      setError('No supported telemetry extensions (.log, .txt, .json, .jsonl, .csv, .sql, .yaml, .diff, .patch, .md, .zip) found.');
      return;
    }
    setFiles((prev) => [...prev, ...loaded].slice(0, 32));
  }

  async function fileToBase64(file: File): Promise<string> {
    const buf = await file.arrayBuffer();
    let binary = '';
    const bytes = new Uint8Array(buf);
    for (let i = 0; i < bytes.byteLength; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  async function handleGenerateSynthetic() {
    setSubmitting(true);
    setError(null);
    try {
      const synth = generateSyntheticIncidentBundle(
        synthScenario === 'RANDOM' ? undefined : synthScenario,
        Date.now(),
      );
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
      if (!res.ok) throw new Error(data.error ?? 'Failed to ingest synthetic bundle.');
      onCreated(String(data.incidentId));
      resetAndClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to generate synthetic incident.');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (tab === 'synthetic') {
      await handleGenerateSynthetic();
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const id = (incidentId.trim() || `inc_${Date.now().toString(36)}`).toLowerCase().replace(/[^a-z0-9_-]/g, '_');
      const bundleTitle = title.trim() || id;

      if (tab === 'upload' && zipFile) {
        const zipBase64 = await fileToBase64(zipFile);
        const res = await fetch('/api/incidents/ingest-zip', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ incidentId: id, title: bundleTitle, zipBase64 }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error ?? 'Failed to ingest ZIP archive.');
        onCreated(String(data.incidentId));
        resetAndClose();
        return;
      }

      const payloadFiles =
        tab === 'upload'
          ? files.map((f) => ({ name: f.name, content: f.content }))
          : pasteContent.trim()
            ? [{ name: pasteName.trim() || 'telemetry.log', content: pasteContent }]
            : [];

      if (payloadFiles.length === 0) {
        throw new Error('Add at least one telemetry file, folder, ZIP archive, or pasted artifact.');
      }

      const res = await fetch('/api/incidents/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incidentId: id, title: bundleTitle, files: payloadFiles }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to ingest incident bundle.');
      onCreated(String(data.incidentId));
      resetAndClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to ingest incident bundle.');
    } finally {
      setSubmitting(false);
    }
  }

  function resetAndClose() {
    setFiles([]);
    setZipFile(null);
    setPasteContent('');
    setIncidentId('');
    setTitle('');
    setError(null);
    onClose();
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Load hidden incident bundle"
    >
      <form
        onSubmit={handleSubmit}
        className="arch-panel w-full max-w-2xl rounded-[6px] text-[#F4F1EA] overflow-hidden"
      >
        <div className="px-5 py-3.5 border-b border-white/[0.08] flex items-center justify-between">
          <div>
            <div className="micro-label text-[#14F195]">Read-Only Zero-Trust Ingestion</div>
            <h2 className="font-display text-base font-semibold mt-0.5">
              Load Hidden Incident Bundle
            </h2>
          </div>
          <button
            type="button"
            onClick={resetAndClose}
            aria-label="Close dialog"
            className="text-[#8A9099] hover:text-[#F4F1EA] p-1 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 text-xs max-h-[75vh] overflow-y-auto">
          {error && (
            <div className="border border-[#E54814]/45 bg-[#E54814]/12 text-[#FFD0C0] rounded-[4px] px-3.5 py-2">
              {error}
            </div>
          )}

          {tab !== 'synthetic' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="block space-y-1.5">
                <span className="micro-label text-[#8A9099]">Bundle ID (optional)</span>
                <input
                  value={incidentId}
                  onChange={(e) => setIncidentId(e.target.value)}
                  placeholder="e.g. judge_unseen_bundle"
                  className="w-full rounded-[4px] border border-white/[0.11] bg-[#0B0D0F] px-3 py-2 font-mono text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
                />
              </label>
              <label className="block space-y-1.5">
                <span className="micro-label text-[#8A9099]">Title (optional)</span>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Derived dynamically if omitted"
                  className="w-full rounded-[4px] border border-white/[0.11] bg-[#0B0D0F] px-3 py-2 text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
                />
              </label>
            </div>
          )}

          <div className="flex flex-wrap border-b border-white/[0.08] gap-5 font-mono text-[10.5px] uppercase tracking-[0.1em]">
            <button
              type="button"
              onClick={() => setTab('upload')}
              className={`pb-2 border-b-2 transition-colors cursor-pointer ${
                tab === 'upload'
                  ? 'border-[#14F195] text-[#F4F1EA]'
                  : 'border-transparent text-[#8A9099] hover:text-[#F4F1EA]'
              }`}
            >
              Files / Folder / ZIP
            </button>
            <button
              type="button"
              onClick={() => setTab('paste')}
              className={`pb-2 border-b-2 transition-colors cursor-pointer ${
                tab === 'paste'
                  ? 'border-[#14F195] text-[#F4F1EA]'
                  : 'border-transparent text-[#8A9099] hover:text-[#F4F1EA]'
              }`}
            >
              Paste Raw Payload
            </button>
            <button
              type="button"
              onClick={() => setTab('synthetic')}
              className={`pb-2 border-b-2 transition-colors cursor-pointer inline-flex items-center gap-1.5 ${
                tab === 'synthetic'
                  ? 'border-[#FFB020] text-[#FFB020]'
                  : 'border-transparent text-[#8A9099] hover:text-[#F4F1EA]'
              }`}
            >
              <Sparkles className="w-3 h-3" />
              Synthetic Self-Test
            </button>
          </div>

          {tab === 'upload' && (
            <div className="space-y-3">
              <div
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragActive(false);
                  void ingestPickedFiles(e.dataTransfer.files);
                }}
                onClick={() => fileInputRef.current?.click()}
                className={`border border-dashed rounded-[5px] p-7 text-center transition-colors cursor-pointer ${
                  dragActive
                    ? 'border-[#14F195] bg-[#14F195]/[0.06]'
                    : 'border-white/[0.16] bg-[#0B0D0F]/60 hover:border-white/30'
                }`}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  multiple
                  accept=".zip,.log,.txt,.jsonl,.json,.csv,.yaml,.yml,.sql,.diff,.patch,.md"
                  className="hidden"
                  onChange={(e) => void ingestPickedFiles(e.target.files)}
                />
                <input
                  ref={folderInputRef}
                  type="file"
                  {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
                  multiple
                  className="hidden"
                  onChange={(e) => void ingestPickedFiles(e.target.files)}
                />
                <Upload className="w-5 h-5 text-[#8A9099] mx-auto mb-2.5" />
                <div className="font-display text-sm text-[#F4F1EA]">
                  Drop unseen incident files or a .zip archive here
                </div>
                <div className="font-mono text-[10px] text-[#8A9099] mt-1.5">
                  .log .txt .jsonl .json .csv .yaml .yml .sql .diff .patch .md .zip
                </div>
                <div className="mt-3 flex items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      fileInputRef.current?.click();
                    }}
                    className="px-3 py-1.5 rounded-[4px] border border-white/[0.14] bg-white/[0.04] hover:border-white/30 font-mono text-[10px] text-[#F4F1EA] cursor-pointer"
                  >
                    Select Files / ZIP
                  </button>
                  <button
                    type="button"
                    onClick={(e) => {
                      e.stopPropagation();
                      folderInputRef.current?.click();
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-[4px] border border-[#14F195]/30 bg-[#14F195]/[0.06] hover:bg-[#14F195]/[0.14] font-mono text-[10px] text-[#14F195] cursor-pointer"
                  >
                    <FolderOpen className="w-3 h-3" />
                    Upload Folder
                  </button>
                </div>
              </div>

              {zipFile && (
                <div className="arch-surface rounded-[4px] px-3.5 py-2.5 flex items-center justify-between font-mono text-[11px]">
                  <span className="inline-flex items-center gap-2 text-[#14F195] truncate">
                    <FileText className="w-3.5 h-3.5" />
                    {zipFile.name}
                  </span>
                  <span className="text-[#8A9099]">{(zipFile.size / 1024).toFixed(1)} KB</span>
                </div>
              )}

              {files.length > 0 && (
                <div className="space-y-1.5 max-h-40 overflow-y-auto">
                  {files.map((f, i) => (
                    <div
                      key={`${f.name}-${i}`}
                      className="arch-surface rounded-[4px] px-3 py-1.5 flex items-center justify-between font-mono text-[10.5px]"
                    >
                      <span className="text-[#F4F1EA] truncate">{f.name}</span>
                      <span className="text-[#8A9099] shrink-0 ml-2">{(f.size / 1024).toFixed(1)} KB</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {tab === 'paste' && (
            <div className="space-y-2.5">
              <label className="block space-y-1">
                <span className="micro-label text-[#8A9099]">Artifact Filename</span>
                <input
                  value={pasteName}
                  onChange={(e) => setPasteName(e.target.value)}
                  placeholder="service_errors.log, cloud_logging.json, commit.diff..."
                  className="w-full rounded-[4px] border border-white/[0.11] bg-[#0B0D0F] px-3 py-2 font-mono text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
                />
              </label>
              <label className="block space-y-1">
                <span className="micro-label text-[#8A9099]">Raw Telemetry / Export Content</span>
                <textarea
                  rows={7}
                  value={pasteContent}
                  onChange={(e) => setPasteContent(e.target.value)}
                  placeholder="Paste logs, BigQuery/SQL read-only JSON, Cloud Logging export, Prometheus metrics, Git unified diff, or ticket markdown…"
                  className="w-full rounded-[4px] border border-white/[0.11] bg-[#0B0D0F] p-3 font-mono text-[11px] text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
                />
              </label>
            </div>
          )}

          {tab === 'synthetic' && (
            <div className="space-y-3">
              <div className="arch-surface rounded-[5px] p-4 space-y-2">
                <div className="micro-label text-[#FFB020]">Zero-Hardcoding Verification Utility</div>
                <p className="text-xs text-[#F4F1EA]/85 leading-relaxed">
                  Constructs a brand-new, randomized unseen incident bundle locally (randomized service names, commit SHAs, UTC timestamps, logs, unified diffs, DAG lineage, metrics CSV, and decoy tickets) and submits it to the live Gemini reasoning pipeline.
                </p>
              </div>
              <label className="block space-y-1.5">
                <span className="micro-label text-[#8A9099]">Synthetic Failure Class</span>
                <select
                  value={synthScenario}
                  onChange={(e) => setSynthScenario(e.target.value as SyntheticScenarioKind | 'RANDOM')}
                  className="w-full rounded-[4px] border border-white/[0.12] bg-[#0B0D0F] px-3 py-2 font-mono text-xs text-[#F4F1EA] focus:outline-none focus:border-white/30 cursor-pointer"
                >
                  <option value="RANDOM">Random Unseen Failure Class</option>
                  <option value="SCHEMA_CONTRACT_BREAK">Schema / Data Contract Break</option>
                  <option value="GCP_IAM_AND_RATE_LIMIT">GCP IAM Revocation &amp; 429 Rate Limit</option>
                  <option value="SQL_NULL_EXPLOSION">SQL Transform Division / Null Explosion</option>
                  <option value="DATA_QUALITY_DRIFT">Data-Quality Source Drift</option>
                  <option value="INJECTION_AND_SECRET_LEAK">Prompt Injection + Secret Leak + Fault</option>
                </select>
              </label>
            </div>
          )}
        </div>

        <div className="px-5 py-3.5 border-t border-white/[0.08] flex items-center justify-end gap-2 bg-[#0B0D0F]/70">
          <button
            type="button"
            onClick={resetAndClose}
            className="px-4 py-2 text-[11px] font-mono uppercase tracking-[0.1em] text-[#8A9099] border border-white/[0.12] rounded-[5px] hover:text-[#F4F1EA] hover:border-white/25 cursor-pointer"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting}
            className="px-4 py-2 text-[11px] font-mono uppercase tracking-[0.1em] font-semibold text-[#F4F1EA] bg-[#FF4D00] rounded-[5px] hover:bg-[#FF6320] disabled:opacity-50 cursor-pointer"
          >
            {submitting
              ? 'Processing…'
              : tab === 'synthetic'
                ? 'Generate & Test Unseen Bundle'
                : 'Load & Investigate'}
          </button>
        </div>
      </form>
    </div>
  );
}
