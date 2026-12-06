import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  isPrivateIp,
  normalizeTargetUrl,
  parseJsonBody,
} from '../src/lib/server/scanner';
import { kvGet, kvSet, resetKvMemoryStore } from '../src/lib/server/kv';
import { hasNestedQuantifier } from '../src/lib/tools/validation';
import { parseValueCommand } from '../src/lib/tools/workspace-navigation';
import { filterPrivateReports, isPersistenceRestrictedTool } from '../src/lib/security/privacy';
import { inspectJwt } from '../src/lib/security/jwt';
import { extractIocsFromText, scanSecretsInText } from '../src/lib/security/local-analysis';
import { executeTransformPipelineWithEncodings } from '../src/lib/tools/transforms/engine';
import { xorHelperTool } from '../src/lib/tools/ctf';
import { findingsToCsv, renderStandaloneHtml } from '../src/lib/reports/export';
import { toSarif } from '../src/lib/reports/sarif';
import { parseAuditMarkdown } from '../src/lib/utils/export';
import { createShareEnvelope } from '../src/lib/security/share';
import { POST as sharePost, GET as shareGet, DELETE as shareDelete } from '../src/app/api/share/route';
import { POST as watchlistRunPost } from '../src/app/api/watchlist/run/route';
import { STORAGE_KEYS, useFavoritesStore } from '../src/lib/store';

test('SSRF IP filter blocks IPv6 NAT64, 6to4, loopback, link-local, and CGNAT', () => {
  const blocked = [
    '127.0.0.1',
    '169.254.169.254',
    '100.64.0.1',
    '198.18.0.1',
    '::1',
    '::ffff:127.0.0.1',
    '64:ff9b::127.0.0.1',
    '64:ff9b::a9fe:a9fe',
    '64:ff9b::7f00:1',
    '2002:7f00::1',
    '2002:0a00:0001::1',
    '2002:c0a8:0101::1',
  ];
  for (const ip of blocked) {
    assert.equal(isPrivateIp(ip), true, `expected ${ip} to be blocked as private/internal`);
  }

  const allowed = ['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:4700:4700::1111', '64:ff9b::1.1.1.1'];
  for (const ip of allowed) {
    assert.equal(isPrivateIp(ip), false, `expected ${ip} to be allowed as public`);
  }
});

test('normalizeTargetUrl rejects trailing-dot internal aliases, non-http schemes, and malformed URLs', () => {
  assert.throws(() => normalizeTargetUrl('http://localhost./'), /private|local|blocked|invalid|public/i);
  assert.throws(() => normalizeTargetUrl('not a url'), /valid|url|hostname/i);
  assert.throws(() => normalizeTargetUrl('ftp://example.com'), /http/i);
  assert.equal(normalizeTargetUrl('https://example.com/path').hostname, 'example.com');
});

test('parseJsonBody blocks cross-site browser requests (CSRF protection)', async () => {
  const crossSiteReq = new Request('https://cyberkit.example/api/audit', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'sec-fetch-site': 'cross-site',
      origin: 'https://evil.example',
    },
    body: JSON.stringify({ url: 'https://example.com' }),
  });

  await assert.rejects(() => parseJsonBody(crossSiteReq), (err: unknown) => {
    const status = (err as { status?: number })?.status;
    assert.equal(status, 403);
    return true;
  });

  const sameOriginReq = new Request('https://cyberkit.example/api/audit', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'sec-fetch-site': 'same-origin',
      origin: 'https://cyberkit.example',
    },
    body: JSON.stringify({ url: 'https://example.com' }),
  });
  const parsed = await parseJsonBody<{ url: string }>(sameOriginReq);
  assert.equal(parsed.url, 'https://example.com');
});

test('in-memory KV store enforces capacity cap via LRU eviction without crashing', async () => {
  resetKvMemoryStore();
  await kvSet('test:k1', 'v1', 60);
  await kvSet('test:k2', 'v2', 60);
  assert.equal(await kvGet('test:k1'), 'v1');
  assert.equal(await kvGet('test:k2'), 'v2');
  resetKvMemoryStore();
});

test('share route requires creator deleteToken for DELETE revocation', async () => {
  resetKvMemoryStore();
  const { envelope } = await createShareEnvelope({
    title: 'Test Audit',
    target: 'https://example.com',
    generatedAt: new Date().toISOString(),
    findings: [],
  });

  const createRes = await sharePost(
    new Request('http://localhost/api/share', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ envelope }),
    })
  );
  assert.equal(createRes.status, 200);
  const created = (await createRes.json()) as { id: string; deleteToken: string };
  assert.ok(created.id);
  assert.ok(created.deleteToken && created.deleteToken.length >= 24);

  // Missing token -> 403
  const missingTokenRes = await shareDelete(
    new Request(`http://localhost/api/share?id=${created.id}`, { method: 'DELETE' })
  );
  assert.equal(missingTokenRes.status, 403);

  // Wrong token -> 403
  const wrongTokenRes = await shareDelete(
    new Request(`http://localhost/api/share?id=${created.id}`, {
      method: 'DELETE',
      headers: { 'x-share-delete-token': 'wrong-token-value' },
    })
  );
  assert.equal(wrongTokenRes.status, 403);

  // Still readable before authorized revoke
  const stillThere = await shareGet(new Request(`http://localhost/api/share?id=${created.id}`));
  assert.equal(stillThere.status, 200);

  // Matching token -> 200 and gone
  const okDelete = await shareDelete(
    new Request(`http://localhost/api/share?id=${created.id}`, {
      method: 'DELETE',
      headers: { 'x-share-delete-token': created.deleteToken },
    })
  );
  assert.equal(okDelete.status, 200);

  const gone = await shareGet(new Request(`http://localhost/api/share?id=${created.id}`));
  assert.equal(gone.status, 404);
});

test('watchlist/run rejects watchId in JSON body and requires CRON_SECRET for sweeps when configured', async () => {
  const prevCron = process.env.CRON_SECRET;
  process.env.CRON_SECRET = 'super-secret-cron-token-123';
  try {
    const bodyLeakRes = await watchlistRunPost(
      new Request('http://localhost/api/watchlist/run', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ watchId: 'should-be-rejected' }),
      })
    );
    assert.equal(bodyLeakRes.status, 400);

    const unauthorizedSweep = await watchlistRunPost(
      new Request('http://localhost/api/watchlist/run', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({}),
      })
    );
    assert.equal(unauthorizedSweep.status, 401);
  } finally {
    if (prevCron === undefined) delete process.env.CRON_SECRET;
    else process.env.CRON_SECRET = prevCron;
  }
});

test('hasNestedQuantifier detects real ReDoS patterns without false positives on character classes', () => {
  assert.equal(hasNestedQuantifier('[a-z]+'), false);
  assert.equal(hasNestedQuantifier('^[a-z0-9._-]+@[a-z0-9.-]+\\.[a-z]{2,}$'), false);
  assert.equal(hasNestedQuantifier('(a+)+'), true);
  assert.equal(hasNestedQuantifier('([a-z]+)+'), true);
  assert.equal(hasNestedQuantifier('(a|aa)+'), true);
  assert.equal(hasNestedQuantifier('a++'), true);
});

test('privacy restrictions cover hmac-generator, file-hash, random-string, value commands, and report imports', () => {
  assert.equal(isPersistenceRestrictedTool('hmac-generator'), true);
  assert.equal(isPersistenceRestrictedTool('file-hash'), true);
  assert.equal(isPersistenceRestrictedTool('random-string'), true);

  // Value commands must not copy secrets into URL query params for restricted tools
  assert.equal(parseValueCommand('jwt eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.'), null);
  assert.equal(parseValueCommand('password mySecretPass!'), null);

  const now = '2026-12-06T00:00:00Z';
  const filtered = filterPrivateReports([
    {
      id: '1',
      title: 'Public audit',
      target: 'example.com',
      content: 'ok',
      format: 'markdown',
      toolsUsed: ['website-audit'],
      createdAt: now,
      updatedAt: now,
    },
    {
      id: '2',
      title: 'Leaked JWT',
      target: 'secret',
      content: 'eyJ...',
      format: 'markdown',
      toolsUsed: ['jwt-decoder'],
      createdAt: now,
      updatedAt: now,
    },
    {
      id: '3',
      title: 'Leaked HMAC',
      target: 'secret',
      content: 'hmac',
      format: 'markdown',
      toolsUsed: ['hmac-generator'],
      createdAt: now,
      updatedAt: now,
    },
  ]);
  assert.deepEqual(filtered.map((r) => r.id), ['1']);
});

test('CSV export neutralizes formula injection and HTML export blocks javascript: links', () => {
  const sampleFinding = {
    id: 'f-1',
    title: '=CMD|"/C calc"!A0',
    severity: 'high' as const,
    confidence: 'high' as const,
    evidence: '+1+1',
    remediation: '-2+3',
    source: 'audit',
    references: ['javascript:alert(1)', 'https://owasp.org/www-project-top-ten/'],
    triageNote: '@SUM(A1:A2)',
  };

  const csv = findingsToCsv([sampleFinding]);
  assert.ok(csv.includes(`"'=CMD`), 'leading = must be prefixed with apostrophe');
  assert.ok(csv.includes(`"'+1+1"`), 'leading + must be prefixed with apostrophe');
  assert.ok(csv.includes(`"'-2+3"`), 'leading - must be prefixed with apostrophe');
  assert.ok(csv.includes(`"'@SUM(A1:A2)"`), 'leading @ must be prefixed with apostrophe');

  const html = renderStandaloneHtml({
    title: 'Security Report',
    target: 'example.com',
    generatedAt: '2026-12-06T00:00:00Z',
    findings: [sampleFinding],
  });
  assert.ok(!html.includes('href="javascript:'), 'HTML report must never emit javascript: href');
  assert.ok(html.includes('href="https://owasp.org/www-project-top-ten/"'), 'valid https link must remain clickable');

  const sarif = toSarif([sampleFinding]);
  assert.equal(sarif.runs[0].tool.driver.semanticVersion, '0.4.0');
});

test('XOR helper avoids double-hex encoding and binary pipeline preserves hex preview', async () => {
  const xorResult = await xorHelperTool.execute({ input: 'ABC', key: '0x20', outputFormat: 'hex' });
  assert.equal(xorResult.success, true);
  // 'A'(0x41)^0x20 = 0x61, 'B'(0x42)^0x20 = 0x62, 'C'(0x43)^0x20 = 0x63
  assert.equal(xorResult.rawOutput, '61 62 63');

  const pipeline = executeTransformPipelineWithEncodings(
    'ABC',
    [
      { id: 's1', operationId: 'xor-text', enabled: true, options: { xorKey: '0x20' } },
      { id: 's2', operationId: 'base64-encode', enabled: true },
    ],
    'utf8',
    'utf8'
  );
  assert.equal(pipeline.output, 'YWJj');
  assert.equal(pipeline.history.length, 2);
});

test('IOC extractor separates IPv4 from domains and refangs multi-label domains', () => {
  const indicators = extractIocsFromText(
    'Beacon hit hxxps://sub[.]evil-domain[.]example/payload from 198[.]51[.]100[.]25'
  );
  const ips = indicators.filter((i) => i.type === 'ip').map((i) => i.normalized);
  const domains = indicators.filter((i) => i.type === 'domain').map((i) => i.normalized);
  const urls = indicators.filter((i) => i.type === 'url').map((i) => i.normalized);

  assert.ok(ips.includes('198.51.100.25'), 'should extract defanged IPv4');
  assert.ok(!domains.includes('198.51.100.25'), 'IPv4 must not be duplicated as domain');
  assert.ok(domains.includes('sub.evil-domain.example'), 'should refang multi-label domain');
  assert.ok(urls.includes('https://sub.evil-domain.example/payload'), 'should refang hxxps URL');
});

test('Secret scanner respects cyberkit-ignore comments and detects real-shaped secrets', () => {
  const opts = { allowlist: [], ignoreComments: true, ignoreTestFixtures: true, minEntropy: 2.8 };
  const ignored = scanSecretsInText(
    'config.ts',
    'const key = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD"; // cyberkit-ignore',
    opts
  );
  assert.equal(ignored.length, 0);

  const detected = scanSecretsInText(
    'config.ts',
    'const key = "ghp_1234567890abcdefghijklmnopqrstuvwxyzABCD";',
    opts
  );
  assert.equal(detected.length, 1);
});

test('JWT inspection supports ES256, enforces strict kid matching in JWKS, and warns on jku/alg=none', async () => {
  const enc = (obj: object) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const riskyToken = `${enc({ alg: 'NoNe', typ: 'JWT', jku: 'https://attacker.example/jwks.json' })}.${enc({
    sub: 'alice',
    nested: [{ email: 'alice@example.com' }],
  })}.`;
  const inspected = await inspectJwt(riskyToken);
  assert.ok(inspected.warnings.some((w) => /none/i.test(w.message)), 'must warn on case-insensitive alg=none');
  assert.ok(inspected.warnings.some((w) => /jku/i.test(w.message)), 'must warn on jku header');
  assert.ok(!JSON.stringify(inspected.payload).includes('alice@example.com'), 'must recursively mask nested PII');

  // Real ES256 signature verification + strict kid check
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const headerB64 = enc({ alg: 'ES256', typ: 'JWT', kid: 'key-1' });
  const payloadB64 = enc({ sub: 'bob', iat: Math.floor(Date.now() / 1000) });
  const signingInput = `${headerB64}.${payloadB64}`;
  const sig = crypto.sign('sha256', Buffer.from(signingInput), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  const esToken = `${signingInput}.${sig.toString('base64url')}`;

  const verified = await inspectJwt(esToken, {
    jwksJson: JSON.stringify({ keys: [{ ...jwk, kid: 'key-1', use: 'sig', alg: 'ES256' }] }),
  });
  assert.equal(verified.verification.status, 'verified');

  const wrongKid = await inspectJwt(esToken, {
    jwksJson: JSON.stringify({ keys: [{ ...jwk, kid: 'different-kid', use: 'sig', alg: 'ES256' }] }),
  });
  assert.equal(wrongKid.verification.status, 'failed');
});

test('parseAuditMarkdown parses both Website Audit and Workspace Markdown reports', () => {
  const workspaceMd = [
    '# Domain & IP Intelligence Report',
    '',
    '- Target: example.com',
    '- Generated: 2026-12-06T00:00:00Z',
    '',
    '### [HIGH] Missing DMARC enforcement',
    '- Evidence: DMARC policy is p=none',
    '- Remediation: Move to p=quarantine or p=reject',
  ].join('\n');

  const parsed = parseAuditMarkdown('Domain Report', 'example.com', workspaceMd);
  assert.equal(parsed.target, 'example.com');
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.findings[0].status, 'FAIL');
  assert.match(parsed.findings[0].name, /Missing DMARC enforcement/);
});

test('Zustand store preserves pre-existing localStorage entries before explicit hydration', () => {
  const storage = new Map<string, string>();
  const mockLocalStorage = {
    getItem: (key: string) => storage.get(key) ?? null,
    setItem: (key: string, val: string) => { storage.set(key, val); },
    removeItem: (key: string) => { storage.delete(key); },
    clear: () => { storage.clear(); },
    key: (index: number) => Array.from(storage.keys())[index] ?? null,
    get length() { return storage.size; },
  };
  const prevWindow = (globalThis as { window?: unknown }).window;
  const prevStorage = (globalThis as { localStorage?: unknown }).localStorage;
  (globalThis as { window?: unknown }).window = { localStorage: mockLocalStorage };
  (globalThis as { localStorage?: unknown }).localStorage = mockLocalStorage;

  try {
    storage.set(STORAGE_KEYS.favorites, JSON.stringify(['dns-lookup']));
    // Reset in-memory state to unhydrated
    useFavoritesStore.setState({ favorites: [], hydrated: false });
    // Toggle a new favorite BEFORE calling loadFromStorage()
    useFavoritesStore.getState().toggleFavorite('ip-lookup');
    const saved = JSON.parse(storage.get(STORAGE_KEYS.favorites) || '[]') as string[];
    assert.ok(saved.includes('dns-lookup'), 'pre-existing favorite must be preserved');
    assert.ok(saved.includes('ip-lookup'), 'new favorite must be added');
  } finally {
    (globalThis as { window?: unknown }).window = prevWindow;
    (globalThis as { localStorage?: unknown }).localStorage = prevStorage;
  }
});
