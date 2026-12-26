import fs from 'node:fs';
import path from 'node:path';
import type { PlaybookDefinition } from './types.ts';

function parseSimpleYamlPlaybook(raw: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  let currentListKey: string | null = null;
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('- ') && currentListKey) {
      const list = (out[currentListKey] as string[]) ?? [];
      list.push(trimmed.slice(2).replace(/^['"]|['"]$/g, ''));
      out[currentListKey] = list;
      continue;
    }
    const kv = trimmed.match(/^([a-zA-Z0-9_]+)\s*:\s*(.*)$/);
    if (kv) {
      const key = kv[1];
      const val = kv[2].trim();
      if (!val) {
        currentListKey = key;
        out[key] = [];
      } else {
        currentListKey = null;
        out[key] = val.replace(/^['"]|['"]$/g, '');
      }
    }
  }
  return out;
}

/**
 * Dynamically loads all failure-class playbooks from `playbooks/` (.json / .yaml / .yml).
 * Adding a new failure class requires only dropping a new playbook file into `playbooks/`
 * with zero changes to agent orchestration code.
 */
export function loadPlaybooks(playbooksDir = path.resolve('playbooks')): PlaybookDefinition[] {
  if (!fs.existsSync(playbooksDir)) return [];
  const entries = fs
    .readdirSync(playbooksDir, { withFileTypes: true })
    .filter((e) => e.isFile() && /\.(json|ya?ml)$/i.test(e.name))
    .sort((a, b) => a.name.localeCompare(b.name));

  const playbooks: PlaybookDefinition[] = [];
  for (const entry of entries) {
    try {
      const fullPath = path.join(playbooksDir, entry.name);
      const raw = fs.readFileSync(fullPath, 'utf8');
      const parsed = entry.name.toLowerCase().endsWith('.json')
        ? (JSON.parse(raw) as Record<string, unknown>)
        : parseSimpleYamlPlaybook(raw);

      if (!parsed.id || !parsed.failure_domain) continue;
      playbooks.push({
        id: String(parsed.id),
        failure_domain: String(parsed.failure_domain),
        display_name: String(parsed.display_name ?? parsed.id),
        description: String(parsed.description ?? ''),
        evidence_sources_to_check: Array.isArray(parsed.evidence_sources_to_check)
          ? parsed.evidence_sources_to_check.map(String)
          : [],
        common_hypotheses: Array.isArray(parsed.common_hypotheses)
          ? parsed.common_hypotheses.map(String)
          : [],
        critic_checks: Array.isArray(parsed.critic_checks) ? parsed.critic_checks.map(String) : [],
        validation_strategy: Array.isArray(parsed.validation_strategy)
          ? parsed.validation_strategy.map(String)
          : [],
        recommended_action_types: Array.isArray(parsed.recommended_action_types)
          ? (parsed.recommended_action_types.map(String) as PlaybookDefinition['recommended_action_types'])
          : ['escalate'],
        source_file: entry.name,
      });
    } catch {
      // Skip malformed playbook gracefully
    }
  }
  return playbooks;
}

export function selectPlaybookForDomain(
  domain: string,
  playbooks: PlaybookDefinition[],
): PlaybookDefinition | null {
  const normalized = domain.trim().toUpperCase();
  const exact = playbooks.find((p) => p.failure_domain.toUpperCase() === normalized);
  if (exact) return exact;
  return playbooks.find((p) => p.failure_domain.toUpperCase() === 'OTHER_UNSEEN') ?? playbooks[0] ?? null;
}
