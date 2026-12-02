import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startUpstashStub, type RunningStub } from '../scripts/upstash-stub.mjs';

const REPLACE_SYNC_RECORD_SCRIPT = `
local existing = redis.call('GET', KEYS[1])
if not existing then return 'MISSING' end
if existing ~= ARGV[1] then return 'CHANGED' end
redis.call('SET', KEYS[1], ARGV[2], 'EX', tonumber(ARGV[3]))
return 'UPDATED'
`;

type PipelineItem = { result?: unknown; error?: string };

function auth(stub: RunningStub) {
  return { Authorization: `Bearer ${stub.token}` };
}

async function pipeline(stub: RunningStub, commands: unknown[][]): Promise<PipelineItem[]> {
  const response = await fetch(`${stub.url}/pipeline`, {
    method: 'POST',
    headers: { ...auth(stub), 'Content-Type': 'application/json' },
    body: JSON.stringify(commands),
  });
  assert.equal(response.status, 200);
  return (await response.json()) as PipelineItem[];
}

async function withStub(run: (stub: RunningStub, directory: string) => Promise<void>) {
  const directory = mkdtempSync(join(tmpdir(), 'cyberkit-stub-'));
  const stub = await startUpstashStub({ port: 0, dataFile: join(directory, 'store.json') });
  try {
    await run(stub, directory);
  } finally {
    await stub.close();
    rmSync(directory, { recursive: true, force: true });
  }
}

test('rejects requests without the stub bearer token', async () => {
  await withStub(async (stub) => {
    const missing = await fetch(`${stub.url}/get/anything`);
    assert.equal(missing.status, 401);

    const wrong = await fetch(`${stub.url}/get/anything`, {
      headers: { Authorization: 'Bearer not-the-token' },
    });
    assert.equal(wrong.status, 401);
  });
});

test('serves the cache and rate-limit command sequence CyberKit uses', async () => {
  await withStub(async (stub) => {
    const results = await pipeline(stub, [
      ['SET', 'cyberkit:cache:key', '{"ok":true}', 'PX', 60_000],
      ['GET', 'cyberkit:cache:key'],
      ['INCR', 'cyberkit:rate:key'],
      ['INCR', 'cyberkit:rate:key'],
      ['PEXPIRE', 'cyberkit:rate:key', 60_000],
      ['PTTL', 'cyberkit:rate:key'],
    ]);

    assert.equal(results[0]?.result, 'OK');
    assert.equal(results[1]?.result, '{"ok":true}');
    assert.equal(results[2]?.result, 1);
    assert.equal(results[3]?.result, 2);
    assert.equal(results[4]?.result, 1);
    const ttl = Number(results[5]?.result);
    assert.ok(ttl > 0 && ttl <= 60_000, `unexpected PTTL: ${ttl}`);
  });
});

test('honours SET NX and XX semantics', async () => {
  await withStub(async (stub) => {
    const results = await pipeline(stub, [
      ['SET', 'lock', 'first', 'NX'],
      ['SET', 'lock', 'second', 'NX'],
      ['GET', 'lock'],
      ['SET', 'lock', 'third', 'XX'],
      ['GET', 'lock'],
    ]);

    assert.equal(results[0]?.result, 'OK');
    assert.equal(results[1]?.result, null);
    assert.equal(results[2]?.result, 'first');
    assert.equal(results[3]?.result, 'OK');
    assert.equal(results[4]?.result, 'third');
  });
});

test('executes the Cloud Sync compare-and-swap EVAL script', async () => {
  await withStub(async (stub) => {
    const key = 'cyberkit:sync:v1:key';
    const results = await pipeline(stub, [
      ['EVAL', REPLACE_SYNC_RECORD_SCRIPT, 1, key, 'missing', 'next', 60],
      ['SET', key, 'current', 'EX', 60],
      ['EVAL', REPLACE_SYNC_RECORD_SCRIPT, 1, key, 'stale', 'next', 60],
      ['GET', key],
      ['EVAL', REPLACE_SYNC_RECORD_SCRIPT, 1, key, 'current', 'next', 60],
      ['GET', key],
      ['PTTL', key],
    ]);

    assert.equal(results[0]?.result, 'MISSING');
    assert.equal(results[2]?.result, 'CHANGED');
    assert.equal(results[3]?.result, 'current');
    assert.equal(results[4]?.result, 'UPDATED');
    assert.equal(results[5]?.result, 'next');
    assert.ok(Number(results[6]?.result) > 0);
  });
});

test('expires keys by PX and reports a missing TTL', async () => {
  await withStub(async (stub) => {
    await pipeline(stub, [['SET', 'short', 'lived', 'PX', 40]]);
    await new Promise((resolve) => setTimeout(resolve, 80));

    const results = await pipeline(stub, [
      ['GET', 'short'],
      ['PTTL', 'short'],
      ['TTL', 'never-set'],
    ]);

    assert.equal(results[0]?.result, null);
    assert.equal(results[1]?.result, -2);
    assert.equal(results[2]?.result, -2);
  });
});

test('serves the REST path form used by the health route', async () => {
  await withStub(async (stub) => {
    const response = await fetch(`${stub.url}/get/cyberkit:health`, { headers: auth(stub) });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { result: null });
  });
});

test('persists values across a restart', async () => {
  const directory = mkdtempSync(join(tmpdir(), 'cyberkit-stub-'));
  const dataFile = join(directory, 'store.json');

  try {
    const first = await startUpstashStub({ port: 0, dataFile });
    await pipeline(first, [['SET', 'persisted', 'yes', 'EX', 300]]);
    await first.close();

    const second = await startUpstashStub({ port: 0, dataFile });
    try {
      const results = await pipeline(second, [['GET', 'persisted']]);
      assert.equal(results[0]?.result, 'yes');
    } finally {
      await second.close();
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test('cachedJson round-trips through the stub instead of the memory fallback', async () => {
  await withStub(async (stub) => {
    const previousUrl = process.env.UPSTASH_REDIS_REST_URL;
    const previousToken = process.env.UPSTASH_REDIS_REST_TOKEN;
    process.env.UPSTASH_REDIS_REST_URL = stub.url;
    process.env.UPSTASH_REDIS_REST_TOKEN = stub.token;

    try {
      const { cachedJson, resetScannerState } = await import('../src/lib/server/scanner');
      resetScannerState();
      let producerCalls = 0;

      const first = await cachedJson('verify:cache-key', 60_000, async () => {
        producerCalls += 1;
        return { value: 42 };
      });
      const second = await cachedJson('verify:cache-key', 60_000, async () => {
        producerCalls += 1;
        return { value: 99 };
      });

      assert.equal(producerCalls, 1);
      assert.deepEqual(first, { value: 42 });
      assert.deepEqual(second, { value: 42 });

      const results = await pipeline(stub, [['KEYS', 'cyberkit:cache:*']]);
      assert.ok(Array.isArray(results[0]?.result) && (results[0]?.result as string[]).length >= 1);
    } finally {
      process.env.UPSTASH_REDIS_REST_URL = previousUrl;
      process.env.UPSTASH_REDIS_REST_TOKEN = previousToken;
    }
  });
});

test('Cloud Sync reports 503 when Redis is not configured', async () => {
  const previousUrl = process.env.UPSTASH_REDIS_REST_URL;
  const previousToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  delete process.env.UPSTASH_REDIS_REST_URL;
  delete process.env.UPSTASH_REDIS_REST_TOKEN;

  try {
    const { PUT } = await import('../src/app/api/sync/route');
    const response = await PUT(
      new Request('http://localhost/api/sync', {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ syncId: 'unconfigured-001' }),
      })
    );

    assert.equal(response.status, 503);
    const payload = (await response.json()) as { errorCode?: string };
    assert.equal(payload.errorCode, 'SYNC_NOT_CONFIGURED');
  } finally {
    process.env.UPSTASH_REDIS_REST_URL = previousUrl;
    process.env.UPSTASH_REDIS_REST_TOKEN = previousToken;
  }
});

