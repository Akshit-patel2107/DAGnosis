import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import type { RepoFileEntry } from '../lib/types';

export function RepoExplorer() {
  const [files, setFiles] = useState<RepoFileEntry[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [content, setContent] = useState<string>('');
  const [loadingList, setLoadingList] = useState(true);
  const [loadingFile, setLoadingFile] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await fetch('/api/repo/tree');
        const data = await res.json();
        if (!res.ok) throw new Error(data.error ?? 'Failed to load repository');
        if (!active) return;
        const list = (data.files ?? []) as RepoFileEntry[];
        setFiles(list);
        const preferred = list.find((f) => f.path === 'README.md') ?? list[0];
        if (preferred) setSelectedPath(preferred.path);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load repository tree');
      } finally {
        if (active) setLoadingList(false);
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!selectedPath) return;
    let active = true;
    setLoadingFile(true);
    setError(null);
    (async () => {
      try {
        const res = await fetch(`/api/repo/file?path=${encodeURIComponent(selectedPath)}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error ?? 'Failed to read file');
        if (active) setContent(String(data.content ?? ''));
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load file');
      } finally {
        if (active) setLoadingFile(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [selectedPath]);

  async function handleCopy() {
    await navigator.clipboard.writeText(content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="space-y-5 module-enter">
      <div className="arch-panel rounded-[6px] p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="micro-label text-[#14F195]">Standalone Runnable Repository &amp; Governance Docs</div>
          <h2 className="font-display text-2xl font-semibold tracking-[-0.025em] text-[#F4F1EA] mt-1">
            Source Code, README &amp; Compliance Files
          </h2>
          <p className="text-xs text-[#8A9099] mt-1">
            Inspect TypeScript engine, Express read-only gateway, Python companion repo, MODEL_CONFIG, THIRD_PARTY_NOTICES, and LICENSE · {files.length} files
          </p>
        </div>
        <a
          href="/api/repo/download-zip"
          className="inline-flex items-center gap-2 px-4 py-2 text-[11px] font-mono uppercase tracking-[0.12em] font-semibold text-[#FFF8F5] bg-[#FF4D00] rounded-[4px] hover:bg-[#FF6320] transition-colors whitespace-nowrap shrink-0"
        >
          <Download className="w-3.5 h-3.5" />
          Download Standalone Repo .zip
        </a>
      </div>

      <div className="arch-surface rounded-[4px] px-5 py-3 text-xs text-[#14F195] font-mono flex flex-wrap items-center gap-x-5 gap-y-2">
        <span>cp .env.example .env</span>
        <span className="text-white/15">|</span>
        <span>npm install &amp;&amp; npm run dev</span>
        <span className="text-white/15">|</span>
        <span>npm test</span>
        <span className="text-white/15">|</span>
        <span>python dagnosis/agent.py --incident /path/to/bundle</span>
      </div>

      {error && (
        <div className="text-xs text-[#F2B8A6] bg-[#FF4D00]/12 border border-[#FF4D00]/35 rounded-[4px] px-4 py-3">{error}</div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 arch-panel rounded-[6px] overflow-hidden min-h-[540px]">
        <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-white/[0.08] bg-[#090B0C]/70 max-h-[560px] overflow-y-auto">
          <div className="px-4 py-3 border-b border-white/[0.08] micro-label text-[#8A9099]">
            Workspace Files
          </div>
          {loadingList ? (
            <div className="p-4 text-xs text-[#8A9099]">Loading file tree…</div>
          ) : (
            <ul className="divide-y divide-white/[0.05]">
              {files.map((file) => {
                const active = file.path === selectedPath;
                return (
                  <li key={file.path}>
                    <button
                      type="button"
                      onClick={() => setSelectedPath(file.path)}
                      className={`w-full text-left px-4 py-2.5 text-xs flex items-center justify-between gap-2 transition-colors cursor-pointer ${
                        active
                          ? 'bg-white/[0.06] text-[#F4F1EA] border-l-2 border-[#14F195] font-medium'
                          : 'text-[#8A9099] hover:text-[#F4F1EA] hover:bg-white/[0.025]'
                      }`}
                    >
                      <span className="inline-flex items-center gap-2 min-w-0">
                        <FileCode2 className="w-3.5 h-3.5 shrink-0 opacity-75" />
                        <span className="font-mono truncate">{file.path}</span>
                      </span>
                      <span className="font-mono tabular-nums text-[10px] text-[#5B616A] shrink-0">
                        {(file.size / 1024).toFixed(1)}KB
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div className="lg:col-span-8 flex flex-col min-w-0">
          <div className="px-4 py-2.5 border-b border-white/[0.08] flex items-center justify-between gap-3 bg-white/[0.02]">
            <span className="font-mono text-xs font-medium text-[#F4F1EA] truncate">
              {selectedPath}
            </span>
            <button
              type="button"
              onClick={handleCopy}
              disabled={!content}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-mono text-[#F4F1EA] rounded-[4px] border border-white/[0.12] bg-white/[0.025] hover:border-white/[0.28] hover:bg-white/[0.05] transition-colors cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-[#14F195]" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <div className="flex-1 bg-[#090B0C] overflow-auto max-h-[520px]">
            {loadingFile ? (
              <div className="p-5 font-mono text-xs text-[#8A9099]">Reading {selectedPath}…</div>
            ) : (
              <pre className="p-5 font-mono text-xs text-[#F4F1EA]/90 leading-relaxed whitespace-pre">
                {content}
              </pre>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
