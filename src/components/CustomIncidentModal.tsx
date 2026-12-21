import { useRef, useState } from 'react';
import { FileText, Upload, X } from 'lucide-react';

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

export function CustomIncidentModal({ open, onClose, onCreated }: CustomIncidentModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [tab, setTab] = useState<'upload' | 'paste'>('upload');
  const [incidentId, setIncidentId] = useState('');
  const [title, setTitle] = useState('');
  const [files, setFiles] = useState<PendingFile[]>([]);
  const [zipFile, setZipFile] = useState<File | null>(null);
  const [dragActive, setDragActive] = useState(false);

  // Manual paste fields (clean empty placeholders — zero hardcoded sample incidents)
  const [pasteName, setPasteName] = useState('telemetry.log');
  const [pasteContent, setPasteContent] = useState('');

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
    for (const file of picked.slice(0, 24)) {
      const content = await file.text();
      loaded.push({ name: file.name, content: content.slice(0, 120_000), size: file.size });
    }
    setFiles((prev) => [...prev, ...loaded].slice(0, 24));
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

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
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
        throw new Error('Add at least one telemetry file, ZIP archive, or pasted artifact.');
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
      aria-label="Ingest incident bundle"
    >
      <form
        onSubmit={handleSubmit}
        className="arch-panel w-full max-w-2xl rounded-[6px] text-[#F4F1EA] overflow-hidden"
      >
        <div className="px-5 py-3.5 border-b border-white/[0.08] flex items-center justify-between">
          <div>
            <div className="micro-label text-[#8A9099]">Read-Only Bundle Ingestion</div>
            <h2 className="font-display text-base font-semibold mt-0.5">
              Ingest Incident Telemetry Bundle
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

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <label className="block space-y-1.5">
              <span className="micro-label text-[#8A9099]">Bundle ID (optional)</span>
              <input
                value={incidentId}
                onChange={(e) => setIncidentId(e.target.value)}
                placeholder="e.g. prod_etl_incident_01"
                className="w-full rounded-[4px] border border-white/[0.11] bg-[#0B0D0F] px-3 py-2 font-mono text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
              />
            </label>
            <label className="block space-y-1.5">
              <span className="micro-label text-[#8A9099]">Title (optional)</span>
              <input
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Derived from files if omitted"
                className="w-full rounded-[4px] border border-white/[0.11] bg-[#0B0D0F] px-3 py-2 text-[#F4F1EA] placeholder:text-[#5B616A] focus:outline-none focus:border-white/30"
              />
            </label>
          </div>

          {/* Mode Tabs */}
          <div className="flex border-b border-white/[0.08] gap-5 font-mono text-[10.5px] uppercase tracking-[0.1em]">
            <button
              type="button"
              onClick={() => setTab('upload')}
              className={`pb-2 border-b-2 transition-colors cursor-pointer ${
                tab === 'upload'
                  ? 'border-[#14F195] text-[#F4F1EA]'
                  : 'border-transparent text-[#8A9099] hover:text-[#F4F1EA]'
              }`}
            >
              Upload Files / ZIP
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
          </div>

          {tab === 'upload' ? (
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
                className={`border border-dashed rounded-[5px] p-8 text-center transition-colors cursor-pointer ${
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
                <Upload className="w-5 h-5 text-[#8A9099] mx-auto mb-2.5" />
                <div className="font-display text-sm text-[#F4F1EA]">
                  Drop incident files or a .zip archive here
                </div>
                <div className="font-mono text-[10px] text-[#8A9099] mt-1.5">
                  .log .txt .jsonl .json .csv .yaml .sql .diff .patch .md .zip · secrets masked before Gemini call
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
          ) : (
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
            className="px-4 py-2 text-[11px] font-mono uppercase tracking-[0.1em] font-semibold text-[#F4F1EA] bg-[#E54814] rounded-[5px] hover:bg-[#F0521E] disabled:opacity-50 cursor-pointer"
          >
            {submitting ? 'Ingesting…' : 'Ingest & Investigate'}
          </button>
        </div>
      </form>
    </div>
  );
}
