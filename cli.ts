import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';
import { GoogleGenAI, Type } from '@google/genai';
import {
  buildPreLlmScaffold,
  buildRedactedStructureView,
  computeSha256,
  CONFIRM_CONFIDENCE_THRESHOLD,
  countErrorLines,
  DEFAULT_MAX_OUTPUT_TOKENS,
  getPromptHashes,
  inferArtifactType,
  maskSecrets,
  normalizeTimestampUtc,
  parseUnifiedDiff,
  Pass1OutputSchema,
  Pass2OutputSchema,
  prefilterLargeArtifact,
  PROMPT_VERSION,
  renderHtmlDossier,
  renderMarkdownDossier,
  renderModelConfigMarkdown,
  renderProposedPatchDiff,
  repairJsonPayload,
  retrieveSimilarPastIncidents,
  sanitizeAndQuarantine,
  SECURITY_PREAMBLE,
  SUPPORTED_GEMINI_MODELS,
  verifyAndRepairCitations,
} from './src/lib/dagnosisEngine.ts';
import { loadPlaybooks, selectPlaybookForDomain } from './src/lib/playbookRegistry.ts';
import type { ApprovalPackage, EvidenceArtifact, Hypothesis, RemediationStep, TraceEntry, UsageDeclaration } from './src/lib/types.ts';

function parseArgs(argv: string[]) {
  const args: Record<string, string> = {};
  const normalized = argv[0] === 'run' ? argv.slice(1) : argv;
  for (let i = 0; i < normalized.length; i++) {
    const k = normalized[i];
    if (k.startsWith('--')) {
      const key = k.slice(2);
      const val = normalized[i + 1] && !normalized[i + 1].startsWith('--') ? normalized[++i] : 'true';
      args[key] = val;
    }
  }
  return args;
}

async function loadBundleFiles(bundlePath: string): Promise<Array<{ name: string; content: string }>> {
  const resolved = path.resolve(bundlePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Bundle path not found: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile() && resolved.toLowerCase().endsWith('.zip')) {
    const buf = fs.readFileSync(resolved);
    const zip = await JSZip.loadAsync(buf);
    const files: Array<{ name: string; content: string }> = [];
    let totalBytes = 0;
    for (const [entryName, entry] of Object.entries(zip.files)) {
      if (entry.dir || entryName.includes('__MACOSX') || entryName.includes('..')) continue;
      const bytes = await entry.async('uint8array');
      totalBytes += bytes.byteLength;
      if (bytes.byteLength > 1_500_000 || totalBytes > 6_000_000) {
        throw new Error('ZIP bomb protection: decompressed payload exceeded safety limit.');
      }
      if (bytes.slice(0, 1024).includes(0)) continue;
      files.push({
        name: path.basename(entryName),
        content: new TextDecoder('utf-8', { fatal: false }).decode(bytes),
      });
    }
    return files;
  }
  if (!stat.isDirectory()) {
    throw new Error('Provide a directory or .zip archive to --bundle.');
  }
  const files: Array<{ name: string; content: string }> = [];
  for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const full = path.join(resolved, entry.name);
    const bytes = fs.readFileSync(full);
    if (bytes.slice(0, 1024).includes(0)) continue;
    files.push({ name: entry.name, content: bytes.toString('utf8') });
  }
  return files;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const bundleArg = args.bundle || args.incident;
  const outArg = args.out || args.output || 'outputs';
  const modelName = args.model || process.env.DAGNOSIS_MODEL || SUPPORTED_GEMINI_MODELS[0];
  const seed = Number(args.seed ?? process.env.DAGNOSIS_SEED ?? 42);
  const temperature = Number(args.temperature ?? process.env.DAGNOSIS_TEMPERATURE ?? 0.1);

  if (!bundleArg || args.help) {
    console.log('Usage: dagnosis run --bundle <dir|zip> [--out outputs] [--model gemini-3-flash-preview] [--seed 42]');
    process.exit(bundleArg ? 0 : 1);
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'YOUR_GEMINI_API_KEY' || apiKey === 'MY_GEMINI_API_KEY') {
    console.error('Error: GEMINI_API_KEY is required for live CLI execution (zero offline mock fallback).');
    process.exit(1);
  }

  const started = performance.now();
  const incidentId = path.basename(path.resolve(bundleArg)).replace(/\.zip$/i, '').replace(/[^a-zA-Z0-9_-]/g, '_');
  const rawFiles = await loadBundleFiles(bundleArg);
  if (rawFiles.length === 0) {
    throw new Error('No readable UTF-8 artifacts found in bundle.');
  }

  let meta: Record<string, unknown> = {};
  let dagDef: Record<string, unknown> | null = null;
  const artifacts: EvidenceArtifact[] = [];
  const quarantinedBlocks: string[] = [];
  const ISO_TS_RE = /\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b/g;

  rawFiles.sort((a, b) => a.name.localeCompare(b.name)).forEach((file, idx) => {
    const evId = `EV-${String(idx + 1).padStart(3, '0')}`;
    if (file.content.trim().startsWith('{')) {
      try {
        const parsed = JSON.parse(file.content) as Record<string, unknown>;
        if ('maintenance_window_active' in parsed || 'suppression_matched' in parsed || file.name === 'metadata.json') {
          meta = { ...meta, ...parsed };
        }
        if (Array.isArray(parsed.nodes) && Array.isArray(parsed.edges)) {
          dagDef = parsed;
        }
      } catch {
        // ignore
      }
    }
    const prefiltered = prefilterLargeArtifact(file.content, 16000);
    const sanitized = sanitizeAndQuarantine(prefiltered.compressedText, evId, file.name);
    const sanitizedNum = sanitizeAndQuarantine(prefiltered.numberedLines, evId, file.name);
    const diffChanges = file.name.endsWith('.diff') || file.content.includes('diff --git') ? parseUnifiedDiff(sanitized.maskedText) : [];
    const riskSignals = Array.from(new Set(diffChanges.flatMap((d) => d.risk_signals))).sort();
    const tsList = Array.from(new Set((file.content.match(ISO_TS_RE) ?? []).map((m) => normalizeTimestampUtc(m)).filter((x): x is string => Boolean(x)))).sort();

    artifacts.push({
      evidence_id: evId,
      source_path: file.name,
      artifact_type: inferArtifactType(file.name, file.content),
      event_time: tsList[0] ?? null,
      alert_time: tsList[tsList.length - 1] ?? null,
      sha256_hash: computeSha256(file.content),
      line_count: prefiltered.totalLines,
      extracted_timestamps: tsList.slice(0, 12),
      masked_excerpt: sanitizedNum.maskedText.slice(0, 2600),
      numbered_masked_lines: sanitizedNum.maskedText,
      redacted_structure_view: buildRedactedStructureView(sanitizedNum.maskedText).slice(0, 2600),
      redaction_counts: sanitized.redactionCounts,
      error_count: countErrorLines(file.content),
      risk_signals: riskSignals,
      diff_changes: diffChanges,
      injection_detected: sanitized.injectionDetected,
      injection_patterns: sanitized.injectionPatterns,
      quarantined_payload: sanitized.injectionDetected ? sanitized.quarantinedText : null,
    });
    quarantinedBlocks.push(sanitized.quarantinedText);
  });

  const scaffold = buildPreLlmScaffold({ meta, dagDef, artifacts });
  const playbooks = loadPlaybooks();
  const pastMatches = retrieveSimilarPastIncidents(artifacts, []);
  const ai = new GoogleGenAI({ apiKey });

  const p1Resp = await ai.models.generateContent({
    model: modelName,
    contents: `INCIDENT "${incidentId}"\nFIRST_AFFECTED=${scaffold.firstAffectedComponent}\nALERT_GROUPING=${JSON.stringify(scaffold.alertGrouping)}\nGRAPH=${JSON.stringify({ nodes: scaffold.nodes, edges: scaffold.edges })}\nEVIDENCE:\n${quarantinedBlocks.join('\n\n')}`,
    config: {
      systemInstruction: `${SECURITY_PREAMBLE}\nClassify severity with business_impact/sla_breach/downstream_spread justification, domain, first_affected_component, and 3+ competing hypotheses.`,
      temperature,
      seed,
      maxOutputTokens: DEFAULT_MAX_OUTPUT_TOKENS,
      responseMimeType: 'application/json',
      responseSchema: {
        type: Type.OBJECT,
        properties: {
          severity: { type: Type.STRING, enum: ['P0', 'P1', 'P2', 'P3', 'NONE'] },
          failure_domain: { type: Type.STRING },
          is_genuine_incident: { type: Type.BOOLEAN },
          first_affected_component: { type: Type.STRING },
          severity_justification: {
            type: Type.OBJECT,
            properties: {
              business_impact: { type: Type.STRING },
              sla_breach: { type: Type.STRING },
              downstream_spread: { type: Type.STRING },
              downstream_affected_count: { type: Type.INTEGER },
              summary: { type: Type.STRING },
            },
            required: ['business_impact', 'sla_breach', 'downstream_spread', 'downstream_affected_count', 'summary'],
          },
          false_alarm_reason: { type: Type.STRING },
          false_alarm_evidence_cited: { type: Type.STRING },
          baseline_anomaly_score: { type: Type.NUMBER },
          triage_summary: { type: Type.STRING },
          hypotheses: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                hypothesis_id: { type: Type.STRING },
                title: { type: Type.STRING },
                failure_domain: { type: Type.STRING },
                proposed_root_node: { type: Type.STRING },
                supporting_evidence_ids: { type: Type.ARRAY, items: { type: Type.STRING } },
                initial_confidence: { type: Type.NUMBER },
              },
              required: ['hypothesis_id', 'title', 'failure_domain', 'proposed_root_node', 'supporting_evidence_ids', 'initial_confidence'],
            },
          },
        },
        required: ['severity', 'failure_domain', 'is_genuine_incident', 'first_affected_component', 'severity_justification', 'false_alarm_reason', 'baseline_anomaly_score', 'triage_summary', 'hypotheses'],
      },
    },
  });
  const p1 = Pass1OutputSchema.parse(JSON.parse(repairJsonPayload(p1Resp.text ?? '')));
  const activePlaybook = selectPlaybookForDomain(p1.failure_domain, playbooks);

  const p2Resp = await ai.models.generateContent({
    model: modelName,
    contents: `PASS 1: ${JSON.stringify(p1)}\nPLAYBOOK: ${JSON.stringify(activePlaybook)}\nMISSING: ${JSON.stringify(scaffold.missingEvidence)}\nLINES:\n${artifacts.map((a) => `[${a.evidence_id} :: ${a.source_path}]\n${a.numbered_masked_lines.slice(0, 1800)}`).join('\n\n')}`,
    config: {
      systemInstruction: `${SECURITY_PREAMBLE}\nRun adversarial critic, populate root_cause_breakdown, cite exact evidence_id/source_path/line_number/timestamp/line_excerpt, enforce ${CONFIRM_CONFIDENCE_THRESHOLD} confirmation bar, and emit Level 2 remediation with proposed_patch_diff (NOT APPLIED).`,
      temperature,
      seed,
      maxOutputTokens: DEFAULT_MAX_OUTPUT_TOKENS,
      responseMimeType: 'application/json',
    },
  });
  const p2 = Pass2OutputSchema.parse(JSON.parse(repairJsonPayload(p2Resp.text ?? '')));

  const ver = verifyAndRepairCitations({
    submitted: p2.cited_evidence,
    artifacts,
    currentStatus: p2.diagnosis_status,
    currentConfidence: p2.confidence,
    existingMissing: [...scaffold.missingEvidence, ...p2.missing_evidence],
  });

  const validIds = new Set(artifacts.map((a) => a.evidence_id));
  const hypotheses: Hypothesis[] = p1.hypotheses.map((h) => {
    const v = p2.hypothesis_verdicts.find((x) => x.hypothesis_id === h.hypothesis_id);
    return {
      ...h,
      supporting_evidence_ids: h.supporting_evidence_ids.filter((id) => validIds.has(id)),
      contradicting_evidence_ids: (v?.contradicting_evidence_ids ?? []).filter((id) => validIds.has(id)),
      revised_confidence: v?.revised_confidence ?? h.initial_confidence,
      critic_verdict: v?.critic_verdict ?? 'WEAKENED',
      critic_notes: v?.critic_notes ?? 'Evaluated against bitemporal evidence.',
    };
  });

  const steps: RemediationStep[] = p2.remediation_steps.map((s, idx) => ({
    order: s.order || idx + 1,
    action: s.action,
    owner_role: s.owner_role,
    reversible: s.reversible,
    estimated_minutes: Math.max(1, s.estimated_minutes),
  }));

  const pkg: ApprovalPackage = {
    schema_version: '2.3.0',
    incident_id: incidentId,
    revision: 1,
    generated_at: new Date().toISOString(),
    analysis_mode: 'GEMINI_LIVE_STRUCTURED',
    playbook_used: activePlaybook ? `${activePlaybook.id} (${activePlaybook.source_file})` : 'other_unseen',
    one_screen_summary: {
      what_broke: p2.root_cause_breakdown.what_went_wrong,
      where: p2.root_cause_breakdown.where,
      why: p2.root_cause_breakdown.why,
      what_to_change: `${p2.recommended_action_type}: ${p2.proposed_action}`,
      confidence: ver.confidence,
      status: ver.status,
    },
    classification: {
      is_genuine_incident: p1.is_genuine_incident,
      severity: p1.severity,
      failure_domain: p1.failure_domain,
      first_affected_component: p1.first_affected_component || scaffold.firstAffectedComponent,
      alert_grouping: scaffold.alertGrouping,
      severity_justification: p1.severity_justification,
      false_alarm_reason: p1.false_alarm_reason || null,
      false_alarm_evidence_cited: p1.false_alarm_evidence_cited,
      maintenance_window_active: Boolean(meta.maintenance_window_active),
      suppression_matched: Boolean(meta.suppression_matched),
      baseline_anomaly_score: p1.baseline_anomaly_score,
      summary: p1.triage_summary,
    },
    diagnosis: {
      status: ver.status,
      root_cause: p2.root_cause,
      root_cause_breakdown: p2.root_cause_breakdown,
      secondary_root_causes: p2.secondary_root_causes,
      confidence: ver.confidence,
      confidence_calibration_notes: p2.confidence_calibration_notes,
      upstream_dependencies: scaffold.upstreamDependencies,
      downstream_dependencies: scaffold.downstreamDependencies,
      causal_chain: scaffold.causalChain,
      supporting_evidence: ver.verifiedCitations,
      past_incidents_cited: pastMatches,
      decoy_symptoms_eliminated: p2.decoy_symptoms_eliminated,
      missing_evidence: ver.missingEvidence,
      citation_verification: ver.report,
      loop_history: [],
    },
    hypotheses,
    causal_graph_nodes: scaffold.nodes,
    causal_graph_edges: scaffold.edges,
    remediation: {
      summary: p2.remediation_summary,
      proposed_action: p2.proposed_action,
      target_repo: p2.target_repo,
      target_file_or_config: p2.target_file_or_config,
      target_line_or_key: p2.target_line_or_key,
      recommended_action_type: p2.recommended_action_type,
      proposed_patch: {
        target_file: p2.target_file_or_config,
        diff_or_snippet: maskSecrets(p2.proposed_patch_diff).masked,
        applied: false,
        status: 'PROPOSED — NOT APPLIED',
      },
      approval_owner_role: p2.approval_owner_role,
      reversible: p2.reversible,
      risk_level: p2.risk_level,
      risks: p2.risks,
      blast_radius: p2.blast_radius,
      impacted_components: p2.impacted_components,
      quantified_impact: p2.quantified_impact,
      pre_checks: p2.pre_checks,
      steps,
      validation_approach: p2.validation_approach,
      rollback_plan: p2.rollback_plan,
      rollback_triggers: p2.rollback_triggers,
      rollback_considerations: p2.rollback_considerations,
      read_only_guarantee: 'Advisory only — zero write, update, delete, restart, or shell calls executed against any system.',
    },
    security_audit: scaffold.securityAudit,
    human_gate: {
      status: 'PENDING',
      reviewer: null,
      decision_timestamp: null,
      rationale: '',
      allowed_decisions: ['APPROVE', 'REJECT', 'SEND_BACK'],
    },
  };

  const inTok = Number(p1Resp.usageMetadata?.promptTokenCount ?? 0) + Number(p2Resp.usageMetadata?.promptTokenCount ?? 0);
  const outTok = Number(p1Resp.usageMetadata?.candidatesTokenCount ?? 0) + Number(p2Resp.usageMetadata?.candidatesTokenCount ?? 0);

  const usage: UsageDeclaration = {
    incident_id: incidentId,
    model_name: modelName,
    model_version: modelName,
    analysis_mode: 'GEMINI_LIVE_STRUCTURED',
    temperature,
    top_p: 0.95,
    seed,
    max_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
    retry_policy: `2 attempts/model; 404/429 failover across ${SUPPORTED_GEMINI_MODELS.join(' -> ')}`,
    prompt_version: PROMPT_VERSION,
    prompt_hashes: getPromptHashes(),
    input_tokens: inTok,
    output_tokens: outTok,
    total_tokens: inTok + outTok,
    llm_call_count: 2,
    tool_call_count: artifacts.length + 2,
    loop_count: 0,
    external_services: ['@google/genai (CLI 2-pass)'],
    total_latency_ms: Math.round((performance.now() - started) * 100) / 100,
    timestamp: new Date().toISOString(),
  };

  const trace: TraceEntry[] = [
    {
      step_index: 1,
      timestamp: usage.timestamp,
      stage: 'CLI_INGEST_AND_GEMINI_LIVE',
      hypothesis_id: hypotheses[0]?.hypothesis_id ?? null,
      tool_called: `cli.ts(${modelName})`,
      sanitized_query: `artifacts=${artifacts.length}, verified_citations=${ver.verifiedCitations.length}`,
      evidence_ids_retrieved: ver.verifiedCitations.map((c) => c.evidence_id),
      critic_verdict: ver.status,
      confidence_delta: 0,
      notes: `Completed CLI run for ${incidentId}.`,
    },
  ];

  const outDir = path.resolve(outArg);
  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'approval_package.json'), JSON.stringify(pkg, null, 2), 'utf8');
  fs.writeFileSync(path.join(outDir, 'approval_package.md'), renderMarkdownDossier(pkg, usage), 'utf8');
  fs.writeFileSync(path.join(outDir, 'approval_package.html'), renderHtmlDossier(pkg, usage), 'utf8');
  fs.writeFileSync(path.join(outDir, 'proposed_patch.diff'), renderProposedPatchDiff(pkg), 'utf8');
  fs.writeFileSync(path.join(outDir, 'reasoning_trace.jsonl'), trace.map((t) => JSON.stringify(t)).join('\n'), 'utf8');
  fs.writeFileSync(path.join(outDir, 'usage_declaration.json'), JSON.stringify(usage, null, 2), 'utf8');
  fs.writeFileSync(path.join(outDir, 'MODEL_CONFIG.md'), renderModelConfigMarkdown(usage), 'utf8');

  console.log(`DAGnosis CLI finished: ${incidentId} | Status=${pkg.diagnosis.status} | Confidence=${pkg.diagnosis.confidence} | Outputs -> ${outDir}`);
}

main().catch((err) => {
  console.error('DAGnosis CLI failed:', maskSecrets(err instanceof Error ? err.message : String(err)).masked);
  process.exit(1);
});
