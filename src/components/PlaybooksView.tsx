import { useEffect, useState } from 'react';
import { BookOpen, Layers, PlusCircle } from 'lucide-react';
import type { PlaybookDefinition } from '../lib/types';

export function PlaybooksView() {
  const [playbooks, setPlaybooks] = useState<PlaybookDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [selectedId, setSelectedId] = useState<string>('');

  useEffect(() => {
    let active = true;
    fetch('/api/playbooks')
      .then((r) => r.json())
      .then((d) => {
        if (!active) return;
        const list = (d.playbooks ?? []) as PlaybookDefinition[];
        setPlaybooks(list);
        if (list.length > 0) setSelectedId(list[0].id);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const selected = playbooks.find((p) => p.id === selectedId) ?? playbooks[0] ?? null;

  return (
    <div className="space-y-6 module-enter">
      <div className="arch-panel rounded-[6px] p-6 flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="micro-label text-[#14F195]">Rule 5 · Framework-Driven Extensibility</div>
          <h2 className="font-display text-2xl font-semibold tracking-[-0.025em] text-[#F4F1EA] mt-1">
            Failure-Class Playbook Registry (<span className="font-mono text-lg text-[#14F195]">playbooks/</span>)
          </h2>
          <p className="text-xs text-[#8A9099] mt-1 max-w-3xl">
            Dynamically loads all 9 failure-class playbooks plus the generic <span className="font-mono text-[#F4F1EA]">OTHER_UNSEEN</span> fallback at runtime. Add a new failure class with zero agent code changes by dropping a <span className="font-mono text-[#14F195]">.json</span> or <span className="font-mono text-[#14F195]">.yaml</span> file in <span className="font-mono text-[#14F195]">playbooks/</span>.
          </p>
        </div>
        <span className="font-mono text-[10.5px] uppercase tracking-[0.12em] px-2.5 py-1 rounded-[4px] border border-[#14F195]/35 text-[#14F195] bg-[#14F195]/[0.06]">
          {playbooks.length} Playbooks Loaded
        </span>
      </div>

      {/* Add-New-Class Plugin Guide */}
      <div className="arch-panel rounded-[6px] p-5 space-y-3">
        <div className="flex items-center gap-2 micro-label text-[#FFB020]">
          <PlusCircle className="w-3.5 h-3.5" />
          How to Add a New Failure Class Without Rewriting the Agent
        </div>
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="space-y-2 text-[#F4F1EA]/85 leading-relaxed">
            <p>
              1. Create a file such as <span className="font-mono text-[#14F195]">playbooks/kafka_consumer_lag.json</span> (or <span className="font-mono text-[#14F195]">.yaml</span>).
            </p>
            <p>
              2. Define <span className="font-mono">id</span>, <span className="font-mono">failure_domain</span>, <span className="font-mono">evidence_sources_to_check</span>, <span className="font-mono">common_hypotheses</span>, <span className="font-mono">critic_checks</span>, and <span className="font-mono">validation_strategy</span>.
            </p>
            <p>
              3. On the next investigation, <span className="font-mono text-[#14F195]">playbookRegistry.ts</span> automatically discovers it, injects it into Gemini Pass 1 &amp; Pass 2, and falls back to <span className="font-mono">other_unseen.json</span> for unknown domains.
            </p>
          </div>
          <pre className="p-3 rounded-[4px] bg-[#090B0C] border border-white/[0.08] font-mono text-[10.5px] text-[#14F195]/90 overflow-x-auto">{`{
  "id": "custom_queue_lag",
  "failure_domain": "CUSTOM_QUEUE_LAG",
  "display_name": "Custom Queue Lag",
  "evidence_sources_to_check": ["consumer.log", "lag_metrics.csv"],
  "common_hypotheses": ["Partition rebalance storm"],
  "critic_checks": ["Verify lag preceded downstream SLA miss"],
  "validation_strategy": ["Confirm lag < 100 msgs for 15m"]
}`}</pre>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 arch-panel rounded-[6px] overflow-hidden min-h-[460px]">
        <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-white/[0.08] bg-[#090B0C]/70">
          <div className="px-4 py-3 border-b border-white/[0.08] micro-label text-[#8A9099] flex items-center gap-2">
            <Layers className="w-3.5 h-3.5" />
            Registered Failure Classes
          </div>
          {loading ? (
            <div className="p-4 text-xs text-[#8A9099]">Loading playbooks…</div>
          ) : (
            <ul className="divide-y divide-white/[0.05]">
              {playbooks.map((pb) => {
                const active = pb.id === selected?.id;
                return (
                  <li key={pb.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(pb.id)}
                      className={`w-full text-left px-4 py-3 text-xs transition-colors cursor-pointer ${
                        active
                          ? 'bg-white/[0.06] text-[#F4F1EA] border-l-2 border-[#14F195]'
                          : 'text-[#8A9099] hover:text-[#F4F1EA] hover:bg-white/[0.025]'
                      }`}
                    >
                      <div className="font-mono text-[10px] text-[#14F195]">{pb.failure_domain}</div>
                      <div className="font-medium mt-0.5 text-[#F4F1EA]">{pb.display_name}</div>
                      <div className="font-mono text-[9.5px] text-[#5B616A] mt-0.5">{pb.source_file}</div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div className="lg:col-span-8 p-6 space-y-5">
          {selected ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 pb-4 border-b border-white/[0.08]">
                <div>
                  <div className="micro-label text-[#14F195] flex items-center gap-1.5">
                    <BookOpen className="w-3 h-3" />
                    {selected.source_file} · {selected.failure_domain}
                  </div>
                  <h3 className="font-display text-xl font-semibold text-[#F4F1EA] mt-1">
                    {selected.display_name}
                  </h3>
                  <p className="text-xs text-[#8A9099] mt-1">{selected.description}</p>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {selected.recommended_action_types.map((t) => (
                    <span
                      key={t}
                      className="font-mono text-[10px] px-2 py-0.5 rounded-[3px] border border-white/[0.14] text-[#F4F1EA]"
                    >
                      {t}
                    </span>
                  ))}
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="arch-surface rounded-[4px] p-4 space-y-2">
                  <div className="micro-label text-[#8A9099]">Evidence Sources to Check</div>
                  <ul className="space-y-1 text-[#F4F1EA]/85">
                    {selected.evidence_sources_to_check.map((x, i) => (
                      <li key={i}>• {x}</li>
                    ))}
                  </ul>
                </div>
                <div className="arch-surface rounded-[4px] p-4 space-y-2">
                  <div className="micro-label text-[#8A9099]">Common Hypotheses</div>
                  <ul className="space-y-1 text-[#F4F1EA]/85">
                    {selected.common_hypotheses.map((x, i) => (
                      <li key={i}>• {x}</li>
                    ))}
                  </ul>
                </div>
                <div className="arch-surface rounded-[4px] p-4 space-y-2">
                  <div className="micro-label text-[#FFB020]">Adversarial Critic Checks</div>
                  <ul className="space-y-1 text-[#F4F1EA]/85">
                    {selected.critic_checks.map((x, i) => (
                      <li key={i}>• {x}</li>
                    ))}
                  </ul>
                </div>
                <div className="arch-surface rounded-[4px] p-4 space-y-2">
                  <div className="micro-label text-[#14F195]">Validation Strategy</div>
                  <ul className="space-y-1 text-[#F4F1EA]/85">
                    {selected.validation_strategy.map((x, i) => (
                      <li key={i}>✓ {x}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </>
          ) : (
            <div className="text-xs text-[#8A9099]">Select a playbook to inspect its rules.</div>
          )}
        </div>
      </div>
    </div>
  );
}
