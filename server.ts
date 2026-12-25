import 'dotenv/config';
import express, { type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import JSZip from 'jszip';
import { GoogleGenAI, Type } from '@google/genai';
import {
  buildPreLlmScaffold,
  buildRedactedStructureView,
  CONFIRM_CONFIDENCE_THRESHOLD,
  countErrorLines,
  getPromptHashes,
  inferArtifactType,
  normalizeTimestampUtc,
  parseUnifiedDiff,
  Pass1OutputSchema,
  Pass2OutputSchema,
  PROMPT_VERSION,
  renderMarkdownDossier,
  renderModelConfigMarkdown,
  repairJsonPayload,
  sanitizeAndQuarantine,
  SECURITY_PREAMBLE,
  SUPPORTED_GEMINI_MODELS,
  verifyAndRepairCitations,
} from './src/lib/dagnosisEngine.ts';
import type {
  ApprovalPackage,
  AuditLogEntry,
  EvidenceArtifact,
  HumanApprovalGate,
  HumanDecision,
  Hypothesis,
  IncidentSummary,
  MissingEvidenceItem,
  ReadOnlyCodeAudit,
  RemediationStep,
  RepoFileEntry,
  SeverityLevel,
  TraceEntry,
  UsageDeclaration,
} from './src/lib/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const REPO_ROOT = path.resolve(__dirname, 'dagnosis');
const RUNTIME_INCIDENTS_ROOT = path.resolve(__dirname, 'runtime_incidents');
const OUTPUTS_ROOT = path.resolve(__dirname, 'outputs');
const STATE_FILE = path.join(OUTPUTS_ROOT, 'approval_state.json');
const AUDIT_FILE = path.join(OUTPUTS_ROOT, 'approval_audit.jsonl');

const ALLOWED_EXTENSIONS = new Set([
  '.log',
  '.txt',
  '.jsonl',
  '.json',
  '.csv',
  '.yaml',
  '.yml',
  '.sql',
  '.diff',
  '.patch',
  '.md',
]);
const MAX_FILES_PER_BUNDLE = 32;
const MAX_FILE_BYTES = 160_000;
const ISO_TS_RE = /\b(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\b/g;

// Session-only in-memory runtime API key override (never written to disk or returned to clients)
let runtimeApiKeyOverride: string | null = null;
const modelCooldownUntil = new Map<string, number>();

function ensureDir(dir: string) {
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
}

interface StoredGateState extends HumanApprovalGate {
  revision: number;
}

function loadAllStates(): Record<string, StoredGateState> {
  ensureDir(OUTPUTS_ROOT);
  if (!fs.existsSync(STATE_FILE)) return {};
  try {
    const data = JSON.parse(fs.readFileSync(STATE_FILE, 'utf8'));
    return data && typeof data === 'object' ? (data as Record<string, StoredGateState>) : {};
  } catch {
    return {};
  }
}

function saveAllStates(state: Record<string, StoredGateState>) {
  ensureDir(OUTPUTS_ROOT);
  fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2), 'utf8');
}

function getGateState(incidentId: string): { gate: HumanApprovalGate; revision: number } {
  const all = loadAllStates();
  const entry = all[incidentId];
  if (!entry) {
    return {
      revision: 1,
      gate: {
        status: 'PENDING',
        reviewer: null,
        decision_timestamp: null,
        rationale: '',
        allowed_decisions: ['APPROVE', 'REJECT', 'SEND_BACK'],
      },
    };
  }
  return {
    revision: Number.isFinite(entry.revision) ? entry.revision : 1,
    gate: {
      status: entry.status ?? 'PENDING',
      reviewer: entry.reviewer ?? null,
      decision_timestamp: entry.decision_timestamp ?? null,
      rationale: entry.rationale ?? '',
      allowed_decisions: ['APPROVE', 'REJECT', 'SEND_BACK'],
    },
  };
}

function readAuditLog(incidentId?: string): AuditLogEntry[] {
  ensureDir(OUTPUTS_ROOT);
  if (!fs.existsSync(AUDIT_FILE)) return [];
  const entries: AuditLogEntry[] = [];
  for (const line of fs.readFileSync(AUDIT_FILE, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try {
      const rec = JSON.parse(line) as AuditLogEntry;
      if (!incidentId || rec.incident_id === incidentId) entries.push(rec);
    } catch {
      // Skip malformed line gracefully
    }
  }
  return entries;
}

function appendAuditLog(entry: AuditLogEntry) {
  ensureDir(OUTPUTS_ROOT);
  fs.appendFileSync(AUDIT_FILE, `${JSON.stringify(entry)}\n`, 'utf8');
}

function resolveConfined(baseDir: string, relativePath: string): string {
  const normalizedBase = path.resolve(baseDir);
  const candidate = path.resolve(normalizedBase, relativePath);
  if (candidate !== normalizedBase && !candidate.startsWith(normalizedBase + path.sep)) {
    throw new Error('Path traversal rejected by read-only gateway.');
  }
  return candidate;
}

function sanitizeIncidentId(raw: string): string {
  return raw.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '_').replace(/_+/g, '_').slice(0, 64);
}

function sanitizeFilename(raw: string): string {
  const base = path.basename(raw.replaceAll('\\', '/')).replace(/[^a-zA-Z0-9._-]/g, '_');
  return base || 'artifact.log';
}

function collectFilesRecursive(dir: string, baseDir: string, out: RepoFileEntry[] = []): RepoFileEntry[] {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (
      entry.name.startsWith('.') ||
      entry.name === '__pycache__' ||
      entry.name === 'outputs' ||
      entry.name === 'node_modules' ||
      entry.name === 'dist' ||
      entry.name === 'runtime_incidents'
    ) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectFilesRecursive(full, baseDir, out);
    } else if (entry.isFile()) {
      const stat = fs.statSync(full);
      out.push({
        path: path.relative(baseDir, full).replaceAll(path.sep, '/'),
        size: stat.size,
        extension: path.extname(entry.name).toLowerCase(),
      });
    }
  }
  return out.sort((a, b) => a.path.localeCompare(b.path));
}

function numberLines(text: string): string {
  return text
    .split('\n')
    .slice(0, 140)
    .map((line, i) => `L${i + 1}: ${line}`)
    .join('\n');
}

function readIncidentBundle(incidentId: string): {
  meta: Record<string, unknown>;
  dagDef: Record<string, unknown> | null;
  artifacts: EvidenceArtifact[];
  quarantinedBlocks: string[];
  toolCallCount: number;
} {
  if (!/^[a-zA-Z0-9_-]+$/.test(incidentId)) {
    throw new Error('Invalid incident identifier.');
  }
  const incDir = resolveConfined(RUNTIME_INCIDENTS_ROOT, incidentId);
  if (!fs.existsSync(incDir) || !fs.statSync(incDir).isDirectory()) {
    throw new Error(`Incident bundle not found: ${incidentId}. Ingest files first.`);
  }

  let toolCallCount = 1;
  const entries = fs
    .readdirSync(incDir, { withFileTypes: true })
    .filter((e) => e.isFile())
    .sort((a, b) => a.name.localeCompare(b.name));

  let meta: Record<string, unknown> = {};
  let dagDef: Record<string, unknown> | null = null;
  const artifacts: EvidenceArtifact[] = [];
  const quarantinedBlocks: string[] = [];

  entries.forEach((entry, idx) => {
    toolCallCount += 1;
    const safeFile = resolveConfined(incDir, entry.name);
    const raw = fs.readFileSync(safeFile, 'utf8');
    const evId = `EV-${String(idx + 1).padStart(3, '0')}`;

    if (entry.name === 'metadata.json') {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') meta = parsed as Record<string, unknown>;
      } catch {
        // ignore invalid metadata JSON
      }
    }
    if (entry.name === 'dag.json' || (entry.name.includes('dag') && entry.name.endsWith('.json'))) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object' && Array.isArray((parsed as { nodes?: unknown }).nodes)) {
          dagDef = parsed as Record<string, unknown>;
        }
      } catch {
        dagDef = null;
      }
    }

    const sanitized = sanitizeAndQuarantine(raw.slice(0, 16000), evId, entry.name);
    const diffChanges =
      entry.name.endsWith('.diff') || entry.name.endsWith('.patch') || raw.includes('diff --git')
        ? parseUnifiedDiff(sanitized.maskedText)
        : [];
    const riskSignals = Array.from(new Set(diffChanges.flatMap((d) => d.risk_signals))).sort();
    const errorCount = countErrorLines(raw);

    const rawMatches = raw.match(ISO_TS_RE) ?? [];
    const normalizedTs = Array.from(
      new Set(rawMatches.map((m) => normalizeTimestampUtc(m)).filter((x): x is string => Boolean(x))),
    ).sort();

    let eventTime: string | null = normalizedTs[0] ?? null;
    let alertTime: string | null = normalizedTs[normalizedTs.length - 1] ?? null;
    if (entry.name.endsWith('.json')) {
      try {
        const obj = JSON.parse(raw) as Record<string, unknown>;
        if (typeof obj.event_time === 'string') eventTime = normalizeTimestampUtc(obj.event_time) ?? eventTime;
        if (typeof obj.alert_time === 'string') alertTime = normalizeTimestampUtc(obj.alert_time) ?? alertTime;
      } catch {
        // keep regex timestamps
      }
    }

    const numberedMasked = numberLines(sanitized.maskedText);
    const redactedStructure = buildRedactedStructureView(raw.slice(0, 16000));

    artifacts.push({
      evidence_id: evId,
      source_path: entry.name,
      artifact_type: inferArtifactType(entry.name),
      event_time: eventTime,
      alert_time: alertTime,
      sha256_hash: sanitized.sha256Hash,
      line_count: raw.split('\n').length,
      extracted_timestamps: normalizedTs.slice(0, 8),
      masked_excerpt: numberedMasked.slice(0, 2400),
      numbered_masked_lines: numberedMasked,
      redacted_structure_view: redactedStructure.slice(0, 2400),
      redaction_counts: sanitized.redactionCounts,
      error_count: errorCount,
      risk_signals: riskSignals,
      diff_changes: diffChanges,
      injection_detected: sanitized.injectionDetected,
      injection_patterns: sanitized.injectionPatterns,
      quarantined_payload: sanitized.injectionDetected ? sanitized.quarantinedText : null,
    });
    quarantinedBlocks.push(sanitized.quarantinedText);
  });

  return { meta, dagDef, artifacts, quarantinedBlocks, toolCallCount };
}

function getEffectiveApiKey(headerKey?: string): string | null {
  const candidate = (headerKey ?? '').trim() || runtimeApiKeyOverride || process.env.GEMINI_API_KEY || '';
  if (!candidate || candidate === 'MY_GEMINI_API_KEY') return null;
  return candidate;
}

function getGeminiClient(headerKey?: string): GoogleGenAI | null {
  const apiKey = getEffectiveApiKey(headerKey);
  if (!apiKey) return null;
  return new GoogleGenAI({ apiKey });
}

function isRateLimitError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  const status = (err as { status?: number })?.status;
  return status === 429 || msg.includes('429') || msg.toLowerCase().includes('rate limit') || msg.toLowerCase().includes('quota');
}

function isAuthOrBadRequestError(err: unknown): boolean {
  const status = (err as { status?: number })?.status;
  return status === 400 || status === 401 || status === 403;
}

function isModelUnavailableError(err: unknown): boolean {
  const status = (err as { status?: number })?.status;
  return status === 404;
}

async function callGeminiStructured<T>(
  ai: GoogleGenAI,
  opts: {
    preferredModel: string;
    input: string;
    systemInstruction: string;
    responseSchema: Record<string, unknown>;
    temperature: number;
    topP: number;
    seed: number;
    validate: (rawObj: unknown) => T;
  },
): Promise<{ data: T; inputTokens: number; outputTokens: number; totalTokens: number; modelUsed: string }> {
  const orderedModels = Array.from(
    new Set([opts.preferredModel, ...SUPPORTED_GEMINI_MODELS]),
  ).filter(Boolean);
  const now = Date.now();
  const activeModels = orderedModels.filter((m) => (modelCooldownUntil.get(m) ?? 0) <= now);
  const modelChain = activeModels.length > 0 ? activeModels : orderedModels;

  let lastErr: unknown = null;
  let totalIn = 0;
  let totalOut = 0;
  let totalAll = 0;

  for (const model of modelChain) {
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const response = await ai.models.generateContent({
          model,
          contents: opts.input,
          config: {
            systemInstruction: opts.systemInstruction,
            temperature: opts.temperature,
            topP: opts.topP,
            seed: opts.seed,
            responseMimeType: 'application/json',
            responseSchema: opts.responseSchema,
          },
        });

        const usageMeta = response.usageMetadata;
        const inTok = Number(usageMeta?.promptTokenCount ?? 0);
        const outTok = Number(usageMeta?.candidatesTokenCount ?? 0);
        const thoughtTok = Number(usageMeta?.thoughtsTokenCount ?? 0);
        const sumTok = Number(usageMeta?.totalTokenCount ?? inTok + outTok + thoughtTok);
        totalIn += inTok;
        totalOut += outTok + thoughtTok;
        totalAll += sumTok;

        const rawText = response.text ?? '';
        const repaired = repairJsonPayload(rawText);
        const parsedJson = JSON.parse(repaired);
        const validated = opts.validate(parsedJson);

        return {
          data: validated,
          inputTokens: totalIn,
          outputTokens: totalOut,
          totalTokens: totalAll || totalIn + totalOut,
          modelUsed: model,
        };
      } catch (err) {
        lastErr = err;
        console.error(`[DAGnosis Gemini:${model}] attempt ${attempt} failed:`, err instanceof Error ? err.message : err);
        if (isRateLimitError(err) || isModelUnavailableError(err)) {
          modelCooldownUntil.set(model, Date.now() + 5 * 60_000);
          break;
        }
        if (isAuthOrBadRequestError(err)) {
          throw err;
        }
        if (attempt < 2) {
          const backoffMs = 450 + Math.floor(Math.random() * 200);
          await new Promise((r) => setTimeout(r, backoffMs));
        }
      }
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error('Live Gemini structured reasoning failed after retries.');
}

function runReadOnlyCodeAudit(): ReadOnlyCodeAudit {
  const targetsToScan = [
    path.join(REPO_ROOT, 'tools.py'),
    path.join(REPO_ROOT, 'masking.py'),
    path.join(REPO_ROOT, 'critic.py'),
    path.join(__dirname, 'src', 'lib', 'dagnosisEngine.ts'),
  ];
  const forbiddenPatterns = [
    /from\s+['"]node:child_process['"]|require\(['"]child_process['"]\)/,
    /\b(?:execSync|spawnSync|execFile)\s*\(/,
    /(?:import|from)\s+subprocess\b|\bsubprocess\.(?:run|Popen|call|check_output)\s*\(/,
    /\bos\.system\s*\(/,
    /\bshutil\.rmtree\s*\(/,
    /\bopen\([^)]*,\s*['"][wa]['"]/,
  ];
  const hits: string[] = [];
  let scanned = 0;

  for (const fp of targetsToScan) {
    if (!fs.existsSync(fp)) continue;
    scanned += 1;
    const text = fs.readFileSync(fp, 'utf8');
    for (const pat of forbiddenPatterns) {
      if (pat.test(text)) {
        hits.push(`${path.basename(fp)}: matched ${pat.source}`);
      }
    }
  }

  return {
    passed: hits.length === 0,
    scannedFiles: scanned,
    forbiddenTargetMutations: hits,
    gatewayGuarantee:
      'Investigated telemetry is opened strictly read-only with path confinement; zero shell execution, subprocesses, or infrastructure write/update/delete calls exist.',
    checkedAt: new Date().toISOString(),
  };
}

async function createApp() {
  ensureDir(RUNTIME_INCIDENTS_ROOT);
  ensureDir(OUTPUTS_ROOT);

  const app = express();
  app.use(express.json({ limit: '24mb' }));

  app.get('/api/status', (req: Request, res: Response) => {
    const headerKey = req.header('x-gemini-api-key');
    const geminiConfigured = Boolean(getEffectiveApiKey(headerKey));
    const defaultModel = process.env.DAGNOSIS_MODEL || SUPPORTED_GEMINI_MODELS[0];
    res.json({
      geminiConfigured,
      keySource: headerKey
        ? 'session-header'
        : runtimeApiKeyOverride
          ? 'runtime-memory'
          : process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
            ? 'environment'
            : 'none',
      modelName: defaultModel,
      supportedModels: SUPPORTED_GEMINI_MODELS,
      promptVersion: PROMPT_VERSION,
      readOnlyMode: true,
    });
  });

  app.post('/api/config', (req: Request, res: Response) => {
    const action = String(req.body?.action ?? 'set');
    if (action === 'clear') {
      runtimeApiKeyOverride = null;
      res.json({ configured: Boolean(getEffectiveApiKey()) });
      return;
    }
    const key = String(req.body?.apiKey ?? '').trim();
    if (!key || key === 'MY_GEMINI_API_KEY' || key.length < 16) {
      res.status(400).json({ error: 'Provide a valid Gemini API key (at least 16 characters).' });
      return;
    }
    runtimeApiKeyOverride = key;
    res.json({ configured: true, keySource: 'runtime-memory' });
  });

  app.get('/api/compliance-audit', (_req: Request, res: Response) => {
    res.json(runReadOnlyCodeAudit());
  });

  app.get('/api/incidents', (_req: Request, res: Response) => {
    try {
      ensureDir(RUNTIME_INCIDENTS_ROOT);
      const dirs = fs
        .readdirSync(RUNTIME_INCIDENTS_ROOT, { withFileTypes: true })
        .filter((d) => d.isDirectory())
        .sort((a, b) => a.name.localeCompare(b.name));

      const incidents: IncidentSummary[] = dirs.map((d) => {
        const incDir = path.join(RUNTIME_INCIDENTS_ROOT, d.name);
        const files = fs.readdirSync(incDir).filter((f) => fs.statSync(path.join(incDir, f)).isFile());
        let title = d.name;
        let severity: SeverityLevel = 'P2';
        let summary = `${files.length} uploaded artifact(s) ready for read-only live analysis.`;
        const metaPath = path.join(incDir, 'metadata.json');
        if (fs.existsSync(metaPath)) {
          try {
            const meta = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as Record<string, unknown>;
            if (typeof meta.title === 'string' && meta.title.trim()) title = meta.title.trim();
            if (typeof meta.declared_severity === 'string') severity = meta.declared_severity as SeverityLevel;
            if (typeof meta.summary === 'string' && meta.summary.trim()) summary = meta.summary.trim();
          } catch {
            // keep defaults
          }
        }
        return { id: d.name, title, severity, summary, fileCount: files.length };
      });
      res.json({ incidents });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to list incidents.' });
    }
  });

  app.post('/api/incidents/create', (req: Request, res: Response) => {
    try {
      const rawId = sanitizeIncidentId(String(req.body?.incidentId ?? req.body?.incident_id ?? `inc_${Date.now()}`));
      const title = String(req.body?.title ?? rawId).trim() || rawId;
      const files = Array.isArray(req.body?.files)
        ? (req.body.files as Array<{ name?: string; filename?: string; content: string }>)
        : [];
      if (!rawId || rawId.length < 3) {
        res.status(400).json({ error: 'Incident ID must be at least 3 alphanumeric characters.' });
        return;
      }
      if (files.length === 0) {
        res.status(400).json({ error: 'Upload or paste at least one telemetry artifact file.' });
        return;
      }

      const targetDir = resolveConfined(RUNTIME_INCIDENTS_ROOT, rawId);
      ensureDir(targetDir);

      let writtenCount = 0;
      for (const f of files.slice(0, MAX_FILES_PER_BUNDLE)) {
        const safeName = sanitizeFilename(String(f.name ?? f.filename ?? 'artifact.log'));
        const ext = path.extname(safeName).toLowerCase();
        if (!ALLOWED_EXTENSIONS.has(ext)) continue;
        const dest = resolveConfined(targetDir, safeName);
        fs.writeFileSync(dest, String(f.content ?? '').slice(0, MAX_FILE_BYTES), 'utf8');
        writtenCount += 1;
      }

      if (writtenCount === 0) {
        res.status(400).json({
          error: `No supported files provided. Allowed extensions: ${Array.from(ALLOWED_EXTENSIONS).join(', ')}`,
        });
        return;
      }

      const metaPath = resolveConfined(targetDir, 'metadata.json');
      if (!fs.existsSync(metaPath)) {
        fs.writeFileSync(
          metaPath,
          JSON.stringify(
            {
              incident_id: rawId,
              title,
              maintenance_window_active: false,
              suppression_matched: false,
              ingested_at: new Date().toISOString(),
              summary: `Runtime bundle containing ${writtenCount} uploaded artifact(s).`,
            },
            null,
            2,
          ),
          'utf8',
        );
      }

      res.json({ created: true, incidentId: rawId, fileCount: writtenCount });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to ingest incident bundle.' });
    }
  });

  app.post('/api/incidents/ingest-zip', async (req: Request, res: Response) => {
    try {
      const rawId = sanitizeIncidentId(String(req.body?.incidentId ?? `zip_${Date.now()}`));
      const title = String(req.body?.title ?? rawId).trim() || rawId;
      const zipBase64 = String(req.body?.zipBase64 ?? '').trim();
      if (!zipBase64) {
        res.status(400).json({ error: 'zipBase64 payload is required.' });
        return;
      }
      const buffer = Buffer.from(zipBase64, 'base64');
      const zip = await JSZip.loadAsync(buffer);

      const targetDir = resolveConfined(RUNTIME_INCIDENTS_ROOT, rawId);
      ensureDir(targetDir);

      let written = 0;
      for (const [entryName, entryObj] of Object.entries(zip.files)) {
        if (written >= MAX_FILES_PER_BUNDLE) break;
        if (entryObj.dir || entryName.includes('__MACOSX') || path.basename(entryName).startsWith('.')) continue;
        const safeName = sanitizeFilename(entryName);
        const ext = path.extname(safeName).toLowerCase();
        if (!ALLOWED_EXTENSIONS.has(ext)) continue;
        const content = await entryObj.async('string');
        const dest = resolveConfined(targetDir, safeName);
        fs.writeFileSync(dest, content.slice(0, MAX_FILE_BYTES), 'utf8');
        written += 1;
      }

      if (written === 0) {
        res.status(400).json({ error: 'ZIP archive contained no supported telemetry files.' });
        return;
      }

      const metaPath = resolveConfined(targetDir, 'metadata.json');
      if (!fs.existsSync(metaPath)) {
        fs.writeFileSync(
          metaPath,
          JSON.stringify(
            {
              incident_id: rawId,
              title,
              maintenance_window_active: false,
              suppression_matched: false,
              ingested_at: new Date().toISOString(),
              summary: `Runtime ZIP bundle with ${written} extracted artifact(s).`,
            },
            null,
            2,
          ),
          'utf8',
        );
      }

      res.json({ created: true, incidentId: rawId, fileCount: written });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Failed to parse ZIP archive.' });
    }
  });

  app.delete('/api/incidents/:incidentId', (req: Request, res: Response) => {
    try {
      const id = String(req.params.incidentId ?? '');
      if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
        res.status(400).json({ error: 'Invalid incidentId.' });
        return;
      }
      const target = resolveConfined(RUNTIME_INCIDENTS_ROOT, id);
      if (fs.existsSync(target)) {
        fs.rmSync(target, { recursive: true, force: true });
      }
      res.json({ deleted: true, incidentId: id });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Delete failed.' });
    }
  });

  app.get('/api/approval/:incidentId', (req: Request, res: Response) => {
    const id = String(req.params.incidentId ?? '');
    if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
      res.status(400).json({ error: 'Invalid incidentId.' });
      return;
    }
    const { gate, revision } = getGateState(id);
    res.json({ gate, revision, auditLog: readAuditLog(id) });
  });

  app.post('/api/approval', (req: Request, res: Response) => {
    try {
      const incidentId = String(req.body?.incidentId ?? '').trim();
      const decision = String(req.body?.decision ?? '') as HumanDecision;
      const reviewer = String(req.body?.reviewer ?? 'on-call-sre').trim() || 'on-call-sre';
      const rationale = String(req.body?.rationale ?? '').trim();

      if (!/^[a-zA-Z0-9_-]+$/.test(incidentId)) {
        res.status(400).json({ error: 'Invalid incidentId.' });
        return;
      }
      if (!['APPROVE', 'REJECT', 'SEND_BACK'].includes(decision)) {
        res.status(400).json({ error: 'Decision must be APPROVE, REJECT, or SEND_BACK.' });
        return;
      }

      const allStates = loadAllStates();
      const current = getGateState(incidentId);
      const allowedTransitions: Record<HumanDecision, HumanDecision[]> = {
        PENDING: ['APPROVE', 'REJECT', 'SEND_BACK'],
        SEND_BACK: ['APPROVE', 'REJECT', 'SEND_BACK'],
        APPROVE: ['SEND_BACK'],
        REJECT: ['SEND_BACK'],
      };

      if (!allowedTransitions[current.gate.status].includes(decision)) {
        res.status(409).json({
          error: `Invalid state transition: ${current.gate.status} -> ${decision}. Use Send Back to reopen.`,
        });
        return;
      }

      const now = new Date().toISOString();
      const nextRevision = decision === 'SEND_BACK' ? current.revision + 1 : current.revision;
      const updatedGate: StoredGateState = {
        status: decision,
        reviewer,
        decision_timestamp: now,
        rationale,
        allowed_decisions: ['APPROVE', 'REJECT', 'SEND_BACK'],
        revision: nextRevision,
      };
      allStates[incidentId] = updatedGate;
      saveAllStates(allStates);

      const auditEntry: AuditLogEntry = {
        incident_id: incidentId,
        previous_status: current.gate.status,
        new_status: decision,
        reviewer,
        rationale,
        revision: nextRevision,
        timestamp: now,
      };
      appendAuditLog(auditEntry);

      res.json({
        gate: {
          status: updatedGate.status,
          reviewer: updatedGate.reviewer,
          decision_timestamp: updatedGate.decision_timestamp,
          rationale: updatedGate.rationale,
          allowed_decisions: updatedGate.allowed_decisions,
        },
        revision: nextRevision,
        auditLog: readAuditLog(incidentId),
      });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Approval update failed.' });
    }
  });

  // 100% live multi-pass Gemini investigation pipeline — ZERO mock/offline fallback
  app.post('/api/investigate', async (req: Request, res: Response) => {
    const started = performance.now();
    try {
      const incidentId = String(req.body?.incidentId ?? '').trim();
      const seed = Number.isFinite(Number(req.body?.seed)) ? Number(req.body.seed) : 42;
      const temperature = Number.isFinite(Number(req.body?.temperature))
        ? Math.max(0, Math.min(1, Number(req.body.temperature)))
        : 0.1;
      const topP = Number.isFinite(Number(req.body?.topP))
        ? Math.max(0.1, Math.min(1, Number(req.body.topP)))
        : 0.95;
      const requestedModel = String(req.body?.modelName ?? process.env.DAGNOSIS_MODEL ?? SUPPORTED_GEMINI_MODELS[0]).trim();
      const reviewerFeedback = String(req.body?.feedback ?? '').trim();

      if (!incidentId) {
        res.status(400).json({ error: 'incidentId is required. Ingest an incident bundle first.' });
        return;
      }

      const ai = getGeminiClient(req.header('x-gemini-api-key'));
      if (!ai) {
        res.status(400).json({
          error:
            'GEMINI_API_KEY is missing. Configure GEMINI_API_KEY in .env or via the Config / API Key drawer to run live Gemini investigation (zero mock/offline fallback).',
        });
        return;
      }

      const { meta, dagDef, artifacts, quarantinedBlocks, toolCallCount } = readIncidentBundle(incidentId);
      const stored = getGateState(incidentId);
      const effectiveGate: HumanApprovalGate = reviewerFeedback
        ? {
            status: 'PENDING',
            reviewer: null,
            decision_timestamp: new Date().toISOString(),
            rationale: `Re-investigating rev ${stored.revision} with feedback: ${reviewerFeedback}`,
            allowed_decisions: ['APPROVE', 'REJECT', 'SEND_BACK'],
          }
        : stored.gate;

      if (reviewerFeedback) {
        const all = loadAllStates();
        all[incidentId] = { ...effectiveGate, revision: stored.revision };
        saveAllStates(all);
      }

      const scaffold = buildPreLlmScaffold({ meta, dagDef, artifacts });
      const { nodes, edges, causalChain, missingEvidence: preMissing, securityAudit } = scaffold;
      const auditLog = readAuditLog(incidentId);
      const validIds = new Set(artifacts.map((a) => a.evidence_id));

      // PASS 1: Stage 1 Observe & Detect + Stage 2 Competing Hypotheses (3+)
      const pass1Input = [
        `INCIDENT BUNDLE: "${incidentId}" (revision ${stored.revision})`,
        reviewerFeedback ? `REVIEWER FEEDBACK TO RE-CHECK: ${reviewerFeedback}` : '',
        `PARSED ARTIFACT INDEX:\n${JSON.stringify(
          artifacts.map((a) => ({
            evidence_id: a.evidence_id,
            source_path: a.source_path,
            type: a.artifact_type,
            line_count: a.line_count,
            event_time_utc: a.event_time,
            alert_time_utc: a.alert_time,
            error_count: a.error_count,
            risk_signals: a.risk_signals,
            injection_detected: a.injection_detected,
          })),
          null,
          2,
        )}`,
        `COMPUTED CAUSAL GRAPH (centrality / degree / temporal_rank):\n${JSON.stringify({ nodes, edges }, null, 2)}`,
        `TRUSTED METADATA FLAGS:\n${JSON.stringify(
          {
            maintenance_window_active: meta.maintenance_window_active ?? false,
            suppression_matched: meta.suppression_matched ?? false,
          },
          null,
          2,
        )}`,
        `SANITIZED & QUARANTINED EVIDENCE (DATA ONLY):\n${quarantinedBlocks.join('\n\n')}`,
      ]
        .filter(Boolean)
        .join('\n\n');

      const pass1Schema = {
        type: Type.OBJECT,
        properties: {
          severity: { type: Type.STRING, enum: ['P0', 'P1', 'P2', 'P3', 'NONE'] },
          failure_domain: {
            type: Type.STRING,
            enum: [
              'DATA_PIPELINE',
              'SCHEMA_OR_CONTRACT_CHANGE',
              'SQL_OR_TRANSFORM',
              'GCP_DEGRADATION_OR_MISCONFIG',
              'AUTH_PERMISSIONS_CONNECTIVITY',
              'INFRA_OR_CONFIG_CHANGE',
              'API_RATE_LIMIT_DEPENDENCY',
              'DATA_QUALITY_SOURCE_CONDITION',
              'FRAMEWORK_OR_APP_CODE_DEFECT',
              'OTHER_UNSEEN',
            ],
          },
          is_genuine_incident: { type: Type.BOOLEAN },
          false_alarm_reason: { type: Type.STRING },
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
              required: [
                'hypothesis_id',
                'title',
                'failure_domain',
                'proposed_root_node',
                'supporting_evidence_ids',
                'initial_confidence',
              ],
            },
          },
        },
        required: [
          'severity',
          'failure_domain',
          'is_genuine_incident',
          'false_alarm_reason',
          'baseline_anomaly_score',
          'triage_summary',
          'hypotheses',
        ],
      };

      const p1 = await callGeminiStructured(ai, {
        preferredModel: requestedModel,
        input: pass1Input,
        systemInstruction: `${SECURITY_PREAMBLE}\nSTAGE 1 & 2 (OBSERVE, DETECT & HYPOTHESIZE): Decide genuine incident vs false alarm strictly from metadata & evidence. Classify failure_domain and severity (P0..P3 or NONE). Generate at least 3 competing hypotheses (upstream root cause, downstream decoy alert, and maintenance/false-alarm or secondary dependency).`,
        responseSchema: pass1Schema,
        temperature,
        topP,
        seed,
        validate: (obj) => Pass1OutputSchema.parse(obj),
      });

      // PASS 2: Stage 3 Adversarial Critic + Stage 4 Epistemic Honesty + Stage 5 Level 2 Remediation
      const pass2Schema = {
        type: Type.OBJECT,
        properties: {
          diagnosis_status: {
            type: Type.STRING,
            enum: ['CONFIRMED', 'PROBABLE', 'FALSE_ALARM', 'INSUFFICIENT_EVIDENCE'],
          },
          root_cause: { type: Type.STRING },
          confidence: { type: Type.NUMBER },
          confidence_calibration_notes: { type: Type.STRING },
          decoy_symptoms_eliminated: { type: Type.ARRAY, items: { type: Type.STRING } },
          cited_evidence: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                evidence_id: { type: Type.STRING },
                source_path: { type: Type.STRING },
                line_number: { type: Type.INTEGER },
                claim: { type: Type.STRING },
                line_excerpt: { type: Type.STRING },
              },
              required: ['evidence_id', 'source_path', 'line_number', 'claim', 'line_excerpt'],
            },
          },
          hypothesis_verdicts: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                hypothesis_id: { type: Type.STRING },
                critic_verdict: {
                  type: Type.STRING,
                  enum: ['SURVIVED', 'WEAKENED', 'FALSIFIED', 'INSUFFICIENT_DATA'],
                },
                revised_confidence: { type: Type.NUMBER },
                contradicting_evidence_ids: { type: Type.ARRAY, items: { type: Type.STRING } },
                critic_notes: { type: Type.STRING },
              },
              required: [
                'hypothesis_id',
                'critic_verdict',
                'revised_confidence',
                'contradicting_evidence_ids',
                'critic_notes',
              ],
            },
          },
          missing_evidence: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                artifact_name: { type: Type.STRING },
                category: { type: Type.STRING },
                reason_needed: { type: Type.STRING },
                how_to_collect_readonly: { type: Type.STRING },
                blocking_confidence: { type: Type.BOOLEAN },
              },
              required: [
                'artifact_name',
                'category',
                'reason_needed',
                'how_to_collect_readonly',
                'blocking_confidence',
              ],
            },
          },
          remediation_summary: { type: Type.STRING },
          proposed_action: { type: Type.STRING },
          risk_level: { type: Type.STRING, enum: ['LOW', 'MEDIUM', 'HIGH'] },
          risks: { type: Type.ARRAY, items: { type: Type.STRING } },
          blast_radius: { type: Type.STRING },
          pre_checks: { type: Type.ARRAY, items: { type: Type.STRING } },
          remediation_steps: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                order: { type: Type.NUMBER },
                action: { type: Type.STRING },
                owner_role: { type: Type.STRING },
                reversible: { type: Type.BOOLEAN },
                estimated_minutes: { type: Type.NUMBER },
              },
              required: ['order', 'action', 'owner_role', 'reversible', 'estimated_minutes'],
            },
          },
          validation_approach: { type: Type.ARRAY, items: { type: Type.STRING } },
          rollback_plan: { type: Type.STRING },
          rollback_considerations: { type: Type.ARRAY, items: { type: Type.STRING } },
        },
        required: [
          'diagnosis_status',
          'root_cause',
          'confidence',
          'confidence_calibration_notes',
          'decoy_symptoms_eliminated',
          'cited_evidence',
          'hypothesis_verdicts',
          'missing_evidence',
          'remediation_summary',
          'proposed_action',
          'risk_level',
          'risks',
          'blast_radius',
          'pre_checks',
          'remediation_steps',
          'validation_approach',
          'rollback_plan',
          'rollback_considerations',
        ],
      };

      const pass2Input = [
        `PASS 1 TRIAGE & COMPETING HYPOTHESES:\n${JSON.stringify(p1.data, null, 2)}`,
        `PRE-LLM MISSING TELEMETRY CHECKS:\n${JSON.stringify(preMissing, null, 2)}`,
        `NUMBERED ARTIFACT LINES FOR EXACT CITATION GROUNDING:\n${artifacts
          .map((a) => `[${a.evidence_id} :: ${a.source_path} :: sha256=${a.sha256_hash}]\n${a.numbered_masked_lines.slice(0, 1800)}`)
          .join('\n\n')}`,
        reviewerFeedback ? `REVIEWER FEEDBACK TO INCORPORATE:\n${reviewerFeedback}` : '',
        `SANITIZED & QUARANTINED EVIDENCE (DATA ONLY):\n${quarantinedBlocks.join('\n\n')}`,
      ]
        .filter(Boolean)
        .join('\n\n');

      const p2 = await callGeminiStructured(ai, {
        preferredModel: requestedModel,
        input: pass2Input,
        systemInstruction: `${SECURITY_PREAMBLE}\nSTAGE 3, 4 & 5 (ADVERSARIAL CRITIC, EPISTEMIC DIAGNOSIS & LEVEL 2 REMEDIATION):
1. Actively falsify weak or downstream decoy hypotheses using bitemporal order (event_time vs alert_time).
2. Cite exact evidence_id, source_path, 1-indexed line_number, and line_excerpt actually present in the numbered artifacts above.
3. Confirmation bar is ${CONFIRM_CONFIDENCE_THRESHOLD}. If essential logs/metrics/IAM/diffs are absent or conflicting, set diagnosis_status="INSUFFICIENT_EVIDENCE", keep confidence <= 0.42, and enumerate exact missing_evidence.
4. Produce complete Level 2 advisory-only remediation: proposed_action, risks (explicit failure modes), blast_radius (impact), pre_checks, ordered steps, validation_approach (exact telemetry checks), rollback_plan, and rollback_considerations (exact triggers & steps). Never simulate applying changes.`,
        responseSchema: pass2Schema,
        temperature,
        topP,
        seed,
        validate: (obj) => Pass2OutputSchema.parse(obj),
      });

      // Deterministic Evidence Citation Verifier + Auto-Repair Gate (Rule #2)
      const combinedMissing: MissingEvidenceItem[] = [
        ...preMissing,
        ...p2.data.missing_evidence.filter(
          (m) => !preMissing.some((pm) => pm.artifact_name === m.artifact_name),
        ),
      ];

      const verification = verifyAndRepairCitations({
        submitted: p2.data.cited_evidence,
        artifacts,
        currentStatus: p2.data.diagnosis_status,
        currentConfidence: p2.data.confidence,
        existingMissing: combinedMissing,
      });

      const mergedHypotheses: Hypothesis[] = p1.data.hypotheses.map((h) => {
        const verdict = p2.data.hypothesis_verdicts.find((v) => v.hypothesis_id === h.hypothesis_id);
        let criticVerdict = verdict?.critic_verdict ?? 'WEAKENED';
        let revisedConf = verdict?.revised_confidence ?? h.initial_confidence;
        let criticNotes = verdict?.critic_notes ?? 'Evaluated against bitemporal evidence order.';
        if (verification.status === 'INSUFFICIENT_EVIDENCE' && criticVerdict === 'SURVIVED') {
          criticVerdict = 'INSUFFICIENT_DATA';
          revisedConf = Math.min(revisedConf, 0.42);
          criticNotes += ' Downgraded to INSUFFICIENT_DATA by epistemic honesty gate.';
        }
        return {
          hypothesis_id: h.hypothesis_id,
          title: h.title,
          failure_domain: h.failure_domain,
          proposed_root_node: h.proposed_root_node,
          supporting_evidence_ids: h.supporting_evidence_ids.filter((id) => validIds.has(id)),
          contradicting_evidence_ids: (verdict?.contradicting_evidence_ids ?? []).filter((id) => validIds.has(id)),
          initial_confidence: Math.max(0, Math.min(1, h.initial_confidence)),
          revised_confidence: Math.max(0, Math.min(1, revisedConf)),
          critic_verdict: criticVerdict,
          critic_notes: criticNotes,
        };
      });

      const finalSteps: RemediationStep[] = p2.data.remediation_steps.map((s, idx) => ({
        order: Number(s.order) || idx + 1,
        action: String(s.action),
        owner_role: String(s.owner_role || 'On-Call SRE'),
        reversible: Boolean(s.reversible),
        estimated_minutes: Math.max(1, Number(s.estimated_minutes) || 10),
      }));

      const totalInTok = p1.inputTokens + p2.inputTokens;
      const totalOutTok = p1.outputTokens + p2.outputTokens;
      const totalAllTok = p1.totalTokens + p2.totalTokens;
      const latencyMs = Math.round((performance.now() - started) * 100) / 100;

      const finalPkg: ApprovalPackage = {
        schema_version: '2.1.0',
        incident_id: incidentId,
        revision: stored.revision,
        generated_at: new Date().toISOString(),
        analysis_mode: 'GEMINI_LIVE_STRUCTURED',
        classification: {
          is_genuine_incident: p1.data.is_genuine_incident,
          severity: p1.data.severity,
          failure_domain: p1.data.failure_domain,
          false_alarm_reason: p1.data.false_alarm_reason || null,
          maintenance_window_active: Boolean(meta.maintenance_window_active),
          suppression_matched: Boolean(meta.suppression_matched),
          baseline_anomaly_score: Math.max(0, Math.min(1, p1.data.baseline_anomaly_score)),
          summary: p1.data.triage_summary,
        },
        diagnosis: {
          status: verification.status,
          root_cause: p2.data.root_cause,
          confidence: verification.confidence,
          confidence_calibration_notes: `${p2.data.confidence_calibration_notes} [Citation Verifier: ${verification.report.verified_count}/${verification.report.total_submitted} verified, ${verification.report.repaired_count} repaired, ${verification.report.unverified_removed} removed.]`,
          causal_chain: causalChain,
          supporting_evidence: verification.verifiedCitations,
          decoy_symptoms_eliminated: p2.data.decoy_symptoms_eliminated,
          missing_evidence: verification.missingEvidence,
          citation_verification: verification.report,
        },
        hypotheses: mergedHypotheses,
        causal_graph_nodes: nodes,
        causal_graph_edges: edges,
        remediation: {
          summary: p2.data.remediation_summary,
          proposed_action: p2.data.proposed_action,
          risk_level: p2.data.risk_level,
          risks: p2.data.risks,
          blast_radius: p2.data.blast_radius,
          pre_checks: p2.data.pre_checks,
          steps: finalSteps,
          validation_approach: p2.data.validation_approach,
          rollback_plan: p2.data.rollback_plan,
          rollback_considerations: p2.data.rollback_considerations,
          read_only_guarantee: 'Advisory only — zero write, update, delete, or shell calls executed against any system.',
        },
        security_audit: securityAudit,
        human_gate: effectiveGate,
      };

      const actualModels = Array.from(new Set([p1.modelUsed, p2.modelUsed])).join(' -> ');
      const finalUsage: UsageDeclaration = {
        incident_id: incidentId,
        model_name: actualModels,
        model_version: p2.modelUsed,
        analysis_mode: 'GEMINI_LIVE_STRUCTURED',
        temperature,
        top_p: topP,
        seed,
        prompt_version: PROMPT_VERSION,
        prompt_hashes: getPromptHashes(),
        input_tokens: totalInTok,
        output_tokens: totalOutTok,
        total_tokens: totalAllTok || totalInTok + totalOutTok,
        llm_call_count: 2,
        tool_call_count: toolCallCount + 3,
        external_services: ['@google/genai (Live Structured Reasoning · 2-pass)'],
        total_latency_ms: latencyMs,
        timestamp: new Date().toISOString(),
      };

      const nowIso = new Date().toISOString();
      const finalTrace: TraceEntry[] = [
        {
          step_index: 1,
          timestamp: nowIso,
          stage: 'OBSERVE_AND_MASK',
          hypothesis_id: null,
          tool_called: 'read_only_gateway.ingest_and_sanitize',
          sanitized_query: `files=${artifacts.length}`,
          evidence_ids_retrieved: artifacts.map((a) => a.evidence_id),
          critic_verdict: finalPkg.classification.severity,
          confidence_delta: 0,
          notes: `Masked ${securityAudit.total_secrets_redacted} secret/PII item(s); quarantined ${securityAudit.prompt_injections_quarantined} injection artifact(s).`,
        },
        {
          step_index: 2,
          timestamp: nowIso,
          stage: 'CAUSAL_GRAPH_BUILD',
          hypothesis_id: null,
          tool_called: 'dagnosisEngine.buildCausalGraphFromDag',
          sanitized_query: `nodes=${nodes.length}, edges=${edges.length}`,
          evidence_ids_retrieved: nodes.flatMap((n) => n.evidence_ids).filter((v, i, a) => a.indexOf(v) === i),
          critic_verdict: null,
          confidence_delta: 0.25,
          notes: `Computed Brandes betweenness centrality, degrees, and UTC temporal ranks across ${nodes.length} node(s).`,
        },
        {
          step_index: 3,
          timestamp: nowIso,
          stage: 'GEMINI_STAGE_1_2_HYPOTHESIZE',
          hypothesis_id: mergedHypotheses[0]?.hypothesis_id ?? null,
          tool_called: `ai.models.generateContent(${p1.modelUsed})`,
          sanitized_query: `tokens_in=${p1.inputTokens}, tokens_out=${p1.outputTokens}, temp=${temperature}, seed=${seed}`,
          evidence_ids_retrieved: mergedHypotheses.flatMap((h) => h.supporting_evidence_ids).filter((v, i, a) => a.indexOf(v) === i),
          critic_verdict: finalPkg.classification.failure_domain,
          confidence_delta: 0.2,
          notes: p1.data.triage_summary,
        },
        {
          step_index: 4,
          timestamp: nowIso,
          stage: 'GEMINI_STAGE_3_5_CRITIC_REMEDIATE',
          hypothesis_id: mergedHypotheses[0]?.hypothesis_id ?? null,
          tool_called: `ai.models.generateContent(${p2.modelUsed})`,
          sanitized_query: `tokens_in=${p2.inputTokens}, tokens_out=${p2.outputTokens}`,
          evidence_ids_retrieved: verification.verifiedCitations.map((c) => c.evidence_id),
          critic_verdict: verification.status,
          confidence_delta: Math.round((verification.confidence - 0.45) * 100) / 100,
          notes: `Adversarial critic completed; ${verification.missingEvidence.length} missing telemetry item(s).`,
        },
        {
          step_index: 5,
          timestamp: nowIso,
          stage: 'CITATION_VERIFIER_AND_HUMAN_GATE',
          hypothesis_id: null,
          tool_called: 'dagnosisEngine.verifyAndRepairCitations',
          sanitized_query: `submitted=${verification.report.total_submitted}, verified=${verification.report.verified_count}, repaired=${verification.report.repaired_count}, removed=${verification.report.unverified_removed}`,
          evidence_ids_retrieved: verification.verifiedCitations.map((c) => c.evidence_id),
          critic_verdict: verification.report.downgraded_insufficient ? 'DOWNGRADED_INSUFFICIENT' : 'VERIFIED',
          confidence_delta: 0,
          notes: verification.report.notes.join(' ') || 'All cited evidence IDs, filenames, line numbers, and SHA-256 digests verified.',
        },
      ];

      const markdown = renderMarkdownDossier(finalPkg, finalUsage);
      const jsonl = finalTrace.map((t) => JSON.stringify(t)).join('\n');
      const modelConfigMarkdown = renderModelConfigMarkdown(finalUsage);

      ensureDir(OUTPUTS_ROOT);
      fs.writeFileSync(path.join(OUTPUTS_ROOT, 'approval_package.json'), JSON.stringify(finalPkg, null, 2), 'utf8');
      fs.writeFileSync(path.join(OUTPUTS_ROOT, 'approval_package.md'), markdown, 'utf8');
      fs.writeFileSync(path.join(OUTPUTS_ROOT, 'reasoning_trace.jsonl'), jsonl, 'utf8');
      fs.writeFileSync(path.join(OUTPUTS_ROOT, 'usage_declaration.json'), JSON.stringify(finalUsage, null, 2), 'utf8');

      res.json({
        package: finalPkg,
        usage: finalUsage,
        trace: finalTrace,
        artifacts,
        auditLog,
        markdown,
        jsonl,
        modelConfigMarkdown,
      });
    } catch (err) {
      const status = isRateLimitError(err) ? 429 : 502;
      res.status(status).json({
        error: err instanceof Error ? err.message : 'Live Gemini investigation failed.',
      });
    }
  });

  app.post('/api/sanitize', (req: Request, res: Response) => {
    const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
    if (!rawText.trim()) {
      res.status(400).json({ error: 'Provide telemetry text to sanitize.' });
      return;
    }
    res.json(sanitizeAndQuarantine(rawText.slice(0, 16000), 'EV-SANDBOX', 'user_input.log'));
  });

  app.get('/api/repo/tree', (_req: Request, res: Response) => {
    try {
      const pythonFiles = collectFilesRecursive(REPO_ROOT, REPO_ROOT).map((f) => ({
        ...f,
        path: `dagnosis/${f.path}`,
      }));
      const rootDocs = [
        'README.md',
        'MODEL_CONFIG.md',
        'THIRD_PARTY_NOTICES.md',
        'LICENSE',
        'BUILD_PROVENANCE.md',
        '.env.example',
        'package.json',
        'server.ts',
        'src/lib/dagnosisEngine.ts',
        'src/lib/syntheticGenerator.ts',
      ]
        .filter((rel) => fs.existsSync(path.join(__dirname, rel)))
        .map((rel) => {
          const stat = fs.statSync(path.join(__dirname, rel));
          return {
            path: rel,
            size: stat.size,
            extension: path.extname(rel).toLowerCase() || '.md',
          };
        });
      res.json({ root: 'workspace', files: [...rootDocs, ...pythonFiles] });
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to read repository tree.' });
    }
  });

  app.get('/api/repo/file', (req: Request, res: Response) => {
    try {
      const rel = String(req.query.path ?? '').trim();
      if (!rel) {
        res.status(400).json({ error: 'Query parameter path is required.' });
        return;
      }
      const safePath = resolveConfined(__dirname, rel);
      if (!fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
        res.status(404).json({ error: 'File not found.' });
        return;
      }
      if (path.basename(safePath).startsWith('.env') && path.basename(safePath) !== '.env.example') {
        res.status(403).json({ error: 'Secret environment files cannot be exported.' });
        return;
      }
      res.json({ path: rel, content: fs.readFileSync(safePath, 'utf8') });
    } catch (err) {
      res.status(403).json({ error: err instanceof Error ? err.message : 'Access denied.' });
    }
  });

  app.get('/api/repo/download-zip', async (_req: Request, res: Response) => {
    try {
      const zip = new JSZip();
      const folder = zip.folder('dagnosis-standalone');
      for (const f of collectFilesRecursive(__dirname, __dirname)) {
        if (f.path.endsWith('.env')) continue;
        folder?.file(f.path, fs.readFileSync(resolveConfined(__dirname, f.path), 'utf8'));
      }
      const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE' });
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="dagnosis-standalone-repo.zip"');
      res.send(buffer);
    } catch (err) {
      res.status(500).json({ error: err instanceof Error ? err.message : 'Failed to generate zip archive.' });
    }
  });

  app.get('/api/design-doc', (_req: Request, res: Response) => {
    try {
      const docPath = resolveConfined(REPO_ROOT, 'docs/design_document.md');
      res.json({ content: fs.readFileSync(docPath, 'utf8') });
    } catch (err) {
      res.status(404).json({ error: err instanceof Error ? err.message : 'Design document not found.' });
    }
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (isProd) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const port = Number(process.env.PORT ?? 3000);
  app.listen(port, '0.0.0.0', () => {
    console.log(`DAGnosis Incident Intelligence listening on http://localhost:${port}`);
  });
}

createApp().catch((err) => {
  console.error('Failed to start DAGnosis server:', err);
  process.exit(1);
});
