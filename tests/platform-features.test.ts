import test from 'node:test';
import assert from 'node:assert/strict';
import {
  fingerprintFinding,
  isSuppressedStatus,
  TRIAGE_STATUSES,
} from '../src/lib/triage';
import {
  alertsFromSnapshot,
  newFindings,
  snapshotFromAuditResponse,
} from '../src/lib/watchlist/utils';
import { emptyWatchlistState, isWatchlistState, type WatchAlert } from '../src/lib/watchlist/types';
import { dueForRun, mergeAlerts, watchStorageKey } from '../src/lib/server/watchlist';
import { buildExportBundle, redactText } from '../src/lib/reports/export';
import { toSarif } from '../src/lib/reports/sarif';
import {
  createShareEnvelope,
  decryptShareEnvelope,
  isShareEnvelope,
} from '../src/lib/security/share';
import type { Finding } from '../src/lib/tools/types';

function finding(id: string, severity: Finding['severity'] = 'high'): Finding {
  return {
    id,
    title: `Finding ${id}`,
    severity,
    confidence: 'high',
    evidence: 'evidence',
    remediation: 'remediation',
    source: 'test',
    references: [],
  };
}

const auditResponse = {
  score: 80,
  grade: 'B',
  hostname: 'example.com',
  scanDepth: 'standard' as const,
  findings: [finding('csp-unsafe-inline'), finding('hsts-missing', 'medium')],
  headers: { 'content-security-policy': "script-src 'unsafe-inline'" },
  redirectChain: [{ url: 'https://example.com', status: 200 }],
  tls: { protocol: 'TLSv1.3', cipher: { name: 'TLS_AES_256_GCM_SHA384' }, validTo: '2027-01-01' },
  resourceInventory: { origins: ['https://cdn.example.net'] },
  supportFiles: { robots: { status: 200, found: true } },
};

test('triage fingerprints are stable and include the target', () => {
  const first = fingerprintFinding({ target: 'example.com', finding: finding('a') });
  const second = fingerprintFinding({ target: 'example.com', finding: finding('a') });
  const otherTarget = fingerprintFinding({ target: 'other.example', finding: finding('a') });
  assert.equal(first, second);
  assert.notEqual(first, otherTarget);
  assert.match(first, /^ckf_[0-9a-f]{16}$/);
  for (const status of TRIAGE_STATUSES) {
    assert.equal(isSuppressedStatus(status), status !== 'open');
  }
});

test('watch snapshot mapper preserves the response edges', () => {
  const snapshot = snapshotFromAuditResponse('2026-01-01T00:00:00.000Z', auditResponse);
  assert.equal(snapshot.score, 80);
  assert.equal(snapshot.grade, 'B');
  assert.equal(snapshot.tls.cipher, 'TLS_AES_256_GCM_SHA384');
  assert.deepEqual(snapshot.findingIds, ['csp-unsafe-inline', 'hsts-missing']);
  assert.deepEqual(snapshot.resourceOrigins, ['https://cdn.example.net']);
  assert.equal(snapshot.supportFiles.robots.found, true);
});

test('first run reports every critical and high finding as new', () => {
  const current = snapshotFromAuditResponse('2026-01-01T00:00:00.000Z', auditResponse);
  assert.deepEqual(
    newFindings(current, undefined).map((item) => item.id),
    ['csp-unsafe-inline']
  );
});

test('alert derivation covers critical, high, and score drop without duplicates', () => {
  const previous = snapshotFromAuditResponse('2026-01-01T00:00:00.000Z', {
    ...auditResponse,
    score: 95,
    findings: [],
  });
  const current = snapshotFromAuditResponse('2026-01-02T00:00:00.000Z', auditResponse);
  const alerts = alertsFromSnapshot({
    targetId: 't-1',
    targetLabel: 'Example',
    targetUrl: 'https://example.com',
    previous,
    current,
  });
  assert.deepEqual(new Set(alerts.map((alert) => alert.kind)), new Set(['new-high', 'score-drop']));
  assert.equal(new Set(alerts.map((alert) => alert.id)).size, alerts.length);
});

test('identical open alerts are merged instead of repeated', () => {
  const alert: WatchAlert = {
    id: 'ak_1',
    targetId: 't-1',
    targetUrl: 'https://example.com',
    targetLabel: 'Example',
    createdAt: '2026-01-01T00:00:00.000Z',
    kind: 'new-high',
    message: 'new high',
    previousScore: null,
    currentScore: 80,
    findings: [],
    acknowledged: false,
  };
  assert.equal(mergeAlerts([alert], [alert]).length, 1);
  assert.equal(mergeAlerts([{ ...alert, acknowledged: true }], [alert]).length, 2);
});

test('due targets respect enabled state, interval, and next run time', () => {
  const base = emptyWatchlistState();
  assert.equal(base.targets.length, 0);
  assert.equal(isWatchlistState(base), true);
  const target = {
    id: 't-1',
    label: 'Example',
    url: 'https://example.com',
    scanDepth: 'standard' as const,
    intervalHours: 24,
    enabled: true,
    createdAt: '2026-01-01T00:00:00.000Z',
    lastRunAt: '2026-01-01T00:00:00.000Z',
    nextRunAt: null,
    lastScore: null,
    lastGrade: null,
    lastStatus: 'never' as const,
    lastError: null,
    changeCount: 0,
    consecutiveFailures: 0,
  };
  const now = Date.parse('2026-01-01T12:00:00.000Z');
  assert.equal(dueForRun(target, now), false);
  assert.equal(dueForRun({ ...target, lastRunAt: null }, now), true);
  assert.equal(dueForRun({ ...target, enabled: false }, now), false);
  assert.equal(dueForRun({ ...target, nextRunAt: '2026-01-01T11:00:00.000Z' }, now), true);
});

test('watch storage keys never contain the raw watch ID', () => {
  const id = 'a'.repeat(43);
  const key = watchStorageKey(id);
  assert.ok(key.endsWith(watchStorageKey(id)));
  assert.equal(key.includes(id), false);
});

test('redaction is literal and case-insensitive, and applies to every format', () => {
  const text = 'Scan of internal.example.com found internal.example.com weak';
  assert.equal(
    redactText(text, { targets: ['internal.example.com'] }),
    'Scan of [redacted] found [redacted] weak'
  );
  const bundle = buildExportBundle({
    title: 'Audit internal.example.com',
    target: 'https://internal.example.com',
    generatedAt: '2026-01-01T00:00:00.000Z',
    findings: [{ ...finding('hsts-missing'), target: 'https://internal.example.com' }],
    redaction: { targets: ['internal.example.com'] },
  });
  for (const output of [bundle.html, bundle.csv, bundle.markdown, bundle.sarif]) {
    assert.equal(output.includes('internal.example.com'), false);
  }
});

test('SARIF output is 2.1.0 with rule and fingerprint metadata', () => {
  const log = toSarif([{ ...finding('hsts-missing'), target: 'https://example.com', fingerprint: 'ckf_0123456789abcdef' }]);
  assert.equal(log.version, '2.1.0');
  assert.equal(log.runs[0].results[0].ruleId, 'hsts-missing');
  assert.equal(log.runs[0].results[0].level, 'error');
  assert.equal(log.runs[0].results[0].partialFingerprints.cyberkitFindingV1, 'ckf_0123456789abcdef');
  assert.equal(log.runs[0].tool.driver.rules.length, 1);
});

test('share envelopes round-trip and reject a wrong key', async () => {
  const payload = { title: 'Report', findings: [finding('a')] };
  const created = await createShareEnvelope(payload);
  assert.equal(isShareEnvelope(created.envelope), true);
  assert.equal(created.key.length, 43);
  const restored = await decryptShareEnvelope<typeof payload>(created.envelope, created.key);
  assert.deepEqual(restored, payload);

  const wrongKey = created.key.replace(/^./, (character) => (character === 'A' ? 'B' : 'A'));
  await assert.rejects(() => decryptShareEnvelope(created.envelope, wrongKey));
});
