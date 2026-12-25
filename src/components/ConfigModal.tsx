import { useState } from 'react';
import { KeyRound, Sliders, X } from 'lucide-react';
import { SUPPORTED_GEMINI_MODELS } from '../lib/dagnosisEngine';

interface ConfigModalProps {
  open: boolean;
  onClose: () => void;
  modelName: string;
  onChangeModel: (model: string) => void;
  temperature: number;
  onChangeTemperature: (t: number) => void;
  seed: number;
  onChangeSeed: (s: number) => void;
  geminiConfigured: boolean | null;
  onKeyUpdated: () => Promise<void>;
}

export function ConfigModal({
  open,
  onClose,
  modelName,
  onChangeModel,
  temperature,
  onChangeTemperature,
  seed,
  onChangeSeed,
  geminiConfigured,
  onKeyUpdated,
}: ConfigModalProps) {
  const [apiKeyInput, setApiKeyInput] = useState('');
  const [saving, setSaving] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!open) return null;

  async function saveRuntimeKey() {
    setSaving(true);
    setError(null);
    setStatusMsg(null);
    try {
      const res = await fetch('/api/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'set', apiKey: apiKeyInput.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error ?? 'Failed to configure API key.');
      setApiKeyInput('');
      setStatusMsg('Session Gemini API key configured in server memory (never persisted to disk).');
      await onKeyUpdated();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to save key.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 backdrop-blur-sm p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Live Gemini Configuration"
    >
      <div className="arch-panel w-full max-w-lg rounded-[6px] text-[#F4F1EA] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-white/[0.08] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Sliders className="w-4 h-4 text-[#14F195]" />
            <div>
              <div className="micro-label text-[#8A9099]">Model &amp; Runtime Governance</div>
              <h2 className="font-display text-base font-semibold">Live Gemini Configuration</h2>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close configuration dialog"
            className="text-[#8A9099] hover:text-[#F4F1EA] p-1 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <label className="block space-y-1.5 sm:col-span-3">
              <span className="micro-label text-[#8A9099]">Gemini Model</span>
              <select
                value={modelName}
                onChange={(e) => onChangeModel(e.target.value)}
                className="w-full rounded-[4px] border border-white/[0.12] bg-[#0B0D0F] px-3 py-2 font-mono text-xs text-[#F4F1EA] focus:outline-none focus:border-white/30 cursor-pointer"
              >
                {SUPPORTED_GEMINI_MODELS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
            </label>
            <label className="block space-y-1.5">
              <span className="micro-label text-[#8A9099]">Temperature</span>
              <input
                type="number"
                step="0.05"
                min="0"
                max="1"
                value={temperature}
                onChange={(e) => onChangeTemperature(Number(e.target.value))}
                className="w-full rounded-[4px] border border-white/[0.12] bg-[#0B0D0F] px-3 py-2 font-mono text-xs text-[#F4F1EA]"
              />
            </label>
            <label className="block space-y-1.5">
              <span className="micro-label text-[#8A9099]">Seed</span>
              <input
                type="number"
                value={seed}
                onChange={(e) => onChangeSeed(Number(e.target.value))}
                className="w-full rounded-[4px] border border-white/[0.12] bg-[#0B0D0F] px-3 py-2 font-mono text-xs text-[#F4F1EA]"
              />
            </label>
            <div className="space-y-1.5">
              <span className="micro-label text-[#8A9099]">Status</span>
              <div
                className={`px-3 py-2 rounded-[4px] border font-mono text-[10.5px] ${
                  geminiConfigured
                    ? 'border-[#14F195]/40 text-[#14F195] bg-[#14F195]/[0.06]'
                    : 'border-[#FF4D00]/40 text-[#FF4D00] bg-[#FF4D00]/[0.06]'
                }`}
              >
                {geminiConfigured ? 'CONNECTED' : 'KEY NEEDED'}
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-white/[0.08] space-y-2.5">
            <div className="flex items-center gap-2 micro-label text-[#8A9099]">
              <KeyRound className="w-3.5 h-3.5 text-[#14F195]" />
              Session Gemini API Key (Optional if .env GEMINI_API_KEY is set)
            </div>
            <div className="flex gap-2">
              <input
                type="password"
                value={apiKeyInput}
                onChange={(e) => setApiKeyInput(e.target.value)}
                placeholder="AIza... (held in server RAM only)"
                className="flex-1 rounded-[4px] border border-white/[0.12] bg-[#0B0D0F] px-3 py-2 font-mono text-xs text-[#F4F1EA] placeholder:text-[#5B616A]"
              />
              <button
                type="button"
                disabled={saving || !apiKeyInput.trim()}
                onClick={() => void saveRuntimeKey()}
                className="px-3.5 py-2 rounded-[4px] bg-[#FF4D00] hover:bg-[#FF6320] text-[#F4F1EA] font-mono text-[10.5px] uppercase tracking-[0.1em] font-semibold disabled:opacity-45 cursor-pointer"
              >
                {saving ? 'Saving…' : 'Apply'}
              </button>
            </div>
            {error && <div className="text-[#FFD0C0] font-mono text-[11px]">{error}</div>}
            {statusMsg && <div className="text-[#14F195] font-mono text-[11px]">{statusMsg}</div>}
          </div>
        </div>

        <div className="px-5 py-3 border-t border-white/[0.08] flex justify-end bg-[#0B0D0F]/70">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 rounded-[4px] border border-white/[0.14] text-[11px] font-mono uppercase tracking-[0.1em] text-[#F4F1EA] hover:border-white/30 cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
