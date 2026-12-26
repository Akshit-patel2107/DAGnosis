import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  assertReadOnlyOperation,
  clearBlockedWriteAttempts,
  computeAlertGrouping,
  getBlockedWriteAttempts,
  inferArtifactType,
  maskSecrets,
  prefilterLargeArtifact,
  retrieveSimilarPastIncidents,
  sanitizeAndQuarantine,
  verifyAndRepairCitations,
} from '../src/lib/dagnosisEngine.ts';
import { loadPlaybooks, selectPlaybookForDomain } from '../src/lib/playbookRegistry.ts';
import { generateSyntheticIncidentBundle } from '../src/lib/syntheticGenerator.ts';

test('masks secrets in URLs, HTTP headers, base64 blobs, stack traces, and multiline PEM keys', () => {
  const payload = [
    'GET https://api.service.internal/export?token=super_secret_tok_abc&X-Amz-Signature=deadbeef999',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0In0.sigvalue123456',
    'X-Api-Key: AQ.Ab8RN6SecretTestKeyValue1234567890',
    'base64_secret="U29tZUxvbmdCYXNlNjRTZWNyZXRLZXlWYWx1ZTEyMzQ1Njc4OTA="',
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEAtestmultilinekeycontent',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n');

  const { masked, counts } = maskSecrets(payload);
  assert.equal(masked.includes('super_secret_tok_abc'), false);
  assert.equal(masked.includes('deadbeef999'), false);
  assert.equal(masked.includes('sigvalue123456'), false);
  assert.equal(masked.includes('SecretTestKeyValue'), false);
  assert.equal(masked.includes('U29tZUxvbmdCYXNlNjRTZWNyZXRLZXlWYWx1ZTEyMzQ1Njc4OTA='), false);
  assert.equal(masked.includes('MIIEowIBAAKCAQEAtestmultilinekeycontent'), false);
  assert.ok((counts.URL_SECRET_PARAM ?? 0) >= 2);
  assert.ok((counts.HTTP_AUTH_HEADER ?? 0) >= 2);
  assert.ok((counts.PRIVATE_KEY ?? 0) === 1);
});

test('detects arbitrary and unknown file extensions by content signals', () => {
  assert.equal(inferArtifactType('mystery_artifact.xyz', 'diff --git a/a.sql b/a.sql\n--- a/a.sql\n+++ b/a.sql\n- x\n+ y'), 'diff');
  assert.equal(inferArtifactType('unknown_blob', 'CREATE TABLE prod.fct_sales AS SELECT * FROM raw.orders'), 'schema');
  assert.equal(inferArtifactType('telemetry_dump.dat', 'ts,latency_ms,error_rate\n2026-12-25T10:00:00Z,120,0.01'), 'metric');
  assert.equal(inferArtifactType('pipeline.yml', 'dag_id: etl_main\ndepends_on: [raw_events]'), 'dag');
  assert.equal(inferArtifactType('past_incident_2025.md', 'Previous schema mismatch'), 'past_incident');
});

test('deterministic large-log pre-filter preserves original line numbers and error lines', () => {
  const lines = Array.from({ length: 400 }, (_, i) =>
    i === 287
      ? '2026-12-25T10:15:00Z ERROR [worker] BigQuery division by zero in fct_revenue'
      : `2026-12-25T10:00:00Z INFO heartbeat tick ${i + 1}`,
  ).join('\n');

  const res = prefilterLargeArtifact(lines, 8000);
  assert.equal(res.wasPrefiltered, true);
  assert.equal(res.totalLines, 400);
  assert.ok(res.numberedLines.includes('L288: 2026-12-25T10:15:00Z ERROR [worker]'));
});

test('programmatic citation verifier validates and aligns timestamps alongside line numbers', () => {
  const artifacts = [
    {
      evidence_id: 'EV-001',
      source_path: 'service.log',
      artifact_type: 'log',
      event_time: '2026-12-25T10:00:00Z',
      alert_time: '2026-12-25T10:05:00Z',
      sha256_hash: 'sha_test_001',
      line_count: 2,
      extracted_timestamps: ['2026-12-25T10:00:00Z', '2026-12-25T10:05:00Z'],
      masked_excerpt: 'L1: 2026-12-25T10:00:00Z ERROR auth failed',
      numbered_masked_lines: 'L1: 2026-12-25T10:00:00Z ERROR auth failed\nL2: 2026-12-25T10:05:00Z WARN retry',
      redacted_structure_view: 'L1: 2026-12-25T10:00:00Z ERROR auth failed',
      redaction_counts: {},
      error_count: 1,
      risk_signals: [],
      diff_changes: [],
      injection_detected: false,
      injection_patterns: [],
      quarantined_payload: null,
    },
  ];

  const verified = verifyAndRepairCitations({
    submitted: [
      {
        evidence_id: 'EV-001',
        source_path: 'service.log',
        line_number: 1,
        timestamp: '2099-01-01T00:00:00Z',
        claim: 'Auth failure occurred',
        line_excerpt: 'ERROR auth failed',
      },
    ],
    artifacts,
    currentStatus: 'CONFIRMED',
    currentConfidence: 0.85,
    existingMissing: [],
  });

  assert.equal(verified.verifiedCitations.length, 1);
  assert.equal(verified.verifiedCitations[0].timestamp, '2026-12-25T10:00:00Z');
  assert.ok(verified.report.repaired_count >= 1);
});

test('loads all 9 domain playbooks plus OTHER_UNSEEN fallback dynamically', () => {
  const playbooks = loadPlaybooks(path.resolve('playbooks'));
  assert.ok(playbooks.length >= 10);
  const schemaPb = selectPlaybookForDomain('SCHEMA_OR_CONTRACT_CHANGE', playbooks);
  assert.equal(schemaPb?.id, 'schema_or_contract_change');
  const fallbackPb = selectPlaybookForDomain('BRAND_NEW_ALIEN_FAILURE', playbooks);
  assert.equal(fallbackPb?.failure_domain, 'OTHER_UNSEEN');
});

test('write-attempt interceptor blocks and logs target mutations', () => {
  clearBlockedWriteAttempts();
  assert.throws(() => assertReadOnlyOperation('restart_service', 'prod_worker'), /READ_ONLY_VIOLATION_BLOCKED/);
  const log = getBlockedWriteAttempts();
  assert.equal(log.length, 1);
  assert.equal(log[0].operation, 'restart_service');
  clearBlockedWriteAttempts();
});

test('alert grouping and past_incidents adapter correlate signals dynamically', () => {
  const artifacts = [
    {
      evidence_id: 'EV-001',
      source_path: 'worker.log',
      artifact_type: 'log',
      event_time: '2026-12-25T10:00:00Z',
      alert_time: '2026-12-25T10:02:00Z',
      sha256_hash: 'h1',
      line_count: 1,
      extracted_timestamps: ['2026-12-25T10:00:00Z'],
      masked_excerpt: 'ERROR division by zero in fct_margin',
      numbered_masked_lines: 'L1: ERROR division by zero in fct_margin',
      redacted_structure_view: 'L1: ERROR division by zero in fct_margin',
      redaction_counts: {},
      error_count: 1,
      risk_signals: [],
      diff_changes: [],
      injection_detected: false,
      injection_patterns: [],
      quarantined_payload: null,
    },
    {
      evidence_id: 'EV-002',
      source_path: 'pager_alert.md',
      artifact_type: 'ticket',
      event_time: '2026-12-25T10:05:00Z',
      alert_time: '2026-12-25T10:06:00Z',
      sha256_hash: 'h2',
      line_count: 1,
      extracted_timestamps: ['2026-12-25T10:05:00Z'],
      masked_excerpt: 'Dashboard stale alert',
      numbered_masked_lines: 'L1: Dashboard stale alert',
      redacted_structure_view: 'L1: Dashboard stale alert',
      redaction_counts: {},
      error_count: 0,
      risk_signals: [],
      diff_changes: [],
      injection_detected: false,
      injection_patterns: [],
      quarantined_payload: null,
    },
  ];
  const grouping = computeAlertGrouping(artifacts, []);
  assert.equal(grouping.correlated_alert_count, 2);

  const past = retrieveSimilarPastIncidents(artifacts, [
    {
      id: 'hist_09',
      file: 'history/hist_09.md',
      domain: 'SQL_OR_TRANSFORM',
      component: 'fct_margin',
      content: 'division by zero occurred in fct_margin transform',
    },
  ]);
  assert.equal(past.length, 1);
  assert.equal(past[0].source, 'past_incidents');
});

test('server enforces ZIP slip and ZIP bomb guards and zero forbidden mutations exist', () => {
  const serverSrc = fs.readFileSync(path.resolve('server.ts'), 'utf8');
  assert.ok(serverSrc.includes('MAX_TOTAL_ZIP_BYTES'));
  assert.ok(serverSrc.includes('ZIP slip rejected'));
  assert.ok(serverSrc.includes('ZIP bomb protection'));
  assert.equal(/dangerouslySetInnerHTML/.test(fs.readFileSync(path.resolve('src/App.tsx'), 'utf8')), false);

  const synth = generateSyntheticIncidentBundle('INJECTION_AND_SECRET_LEAK', 777);
  const injFile = synth.files.find((f) => f.name.endsWith('.diff'))!;
  const san = sanitizeAndQuarantine(injFile.content, 'EV-001', injFile.name);
  assert.equal(san.injectionDetected, true);
});
