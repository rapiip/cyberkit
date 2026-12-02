import test from 'node:test';
import assert from 'node:assert/strict';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { EventEmitter } from 'node:events';
import {
  assertAllowedOutboundPort,
  cachedJson,
  clientIpFromRequest,
  consumeRateLimit,
  fetchPublicHttp,
  fetchPublicHttpWithRedirects,
  fetchWithTimeout,
  isPrivateIp,
  normalizeHostname,
  normalizeTargetUrl,
  parseJsonBody,
  PublicTargetError,
  jsonError,
  readJsonResponse,
  readTextResponse,
  resetScannerState,
} from '../src/lib/server/scanner';

test('fetchWithTimeout keeps abort signal active after response headers arrive', async () => {
  const originalFetch = globalThis.fetch;
  let signal: AbortSignal | undefined;
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    signal = init?.signal as AbortSignal;
    return new Response('body');
  }) as typeof fetch;

  try {
    const response = await fetchWithTimeout('https://provider.example', {}, 10);
    assert.equal(response.status, 200);
    await new Promise((resolve) => setTimeout(resolve, 30));
    assert.equal(signal?.aborted, true, 'body consumers must retain timeout protection after headers arrive');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('parseJsonBody limits declared and streamed request sizes', async () => {
  const largeContentLength = new Request('http://localhost', {
    method: 'POST',
    headers: { 'content-length': '11' },
    body: '{"x":"123"}',
  });
  await assert.rejects(
    parseJsonBody(largeContentLength, 10),
    (error: unknown) => error instanceof PublicTargetError && error.status === 413 && error.code === 'PAYLOAD_TOO_LARGE'
  );

  const streamed = new Request('http://localhost', {
    method: 'POST',
    body: new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('{"x":"123"}'));
        controller.close();
      },
    }),
    ...({ duplex: 'half' } as object),
  });
  await assert.rejects(
    parseJsonBody(streamed, 10),
    (error: unknown) => error instanceof PublicTargetError && error.status === 413 && error.code === 'PAYLOAD_TOO_LARGE'
  );
});

test('parseJsonBody parses valid bounded JSON and rejects malformed JSON', async () => {
  const valid = new Request('http://localhost', { method: 'POST', body: '{"ok":true}' });
  assert.deepEqual(await parseJsonBody(valid), { ok: true });

  const invalid = new Request('http://localhost', { method: 'POST', body: '{invalid' });
  await assert.rejects(parseJsonBody(invalid), /Invalid JSON request body/);
});

test('normalizeHostname accepts domains and strips URL parts', () => {
  assert.equal(normalizeHostname('HTTPS://Example.COM:443/a?b=1'), 'example.com');
  assert.equal(normalizeHostname('example.com.'), 'example.com');
});

test('normalizeHostname accepts IPv6 and unicode domains', () => {
  assert.equal(normalizeHostname('[2001:4860:4860::8888]'), '2001:4860:4860::8888');
  assert.equal(normalizeHostname('https://[2001:4860:4860::8888]/dns-query'), '2001:4860:4860::8888');
  assert.equal(normalizeHostname('mañana.com'), 'xn--maana-pta.com');
  assert.equal(normalizeHostname('https://bücher.example/path'), 'xn--bcher-kva.example');
});

test('normalizeHostname rejects localhost and invalid characters', () => {
  assert.throws(() => normalizeHostname('localhost'), PublicTargetError);
  assert.throws(() => normalizeHostname('bad host'), PublicTargetError);
});

test('normalizeTargetUrl normalizes HTTP targets and removes credentials/hash', () => {
  const url = normalizeTargetUrl('https://user:pass@example.com/path#frag');
  assert.equal(url.toString(), 'https://example.com/path');
});

test('normalizeTargetUrl rejects oversized input before URL parsing', () => {
  assert.throws(() => normalizeTargetUrl(`https://example.com/${'a'.repeat(8192)}`), (error: unknown) =>
    error instanceof PublicTargetError && error.message.includes('maximum length')
  );
});

test('jsonError hides unknown exception messages but preserves public target errors', async () => {
  const internal = await jsonError(new Error('Redis token leaked'));
  const internalBody = await internal.json();
  assert.equal(internal.status, 500);
  assert.equal(internalBody.message, 'Internal Server Error');
  assert.doesNotMatch(JSON.stringify(internalBody), /Redis token leaked/);

  const publicResponse = await jsonError(new PublicTargetError('Invalid hostname', 400, 'INVALID_HOST'));
  const publicBody = await publicResponse.json();
  assert.equal(publicBody.message, 'Invalid hostname');
  assert.equal(publicBody.errorCode, 'INVALID_HOST');
});

test('normalizeTargetUrl rejects non-http protocols', () => {
  assert.throws(() => normalizeTargetUrl('file:///etc/passwd'), PublicTargetError);
});

test('isPrivateIp detects private and loopback ranges', () => {
  assert.equal(isPrivateIp('127.0.0.1'), true);
  assert.equal(isPrivateIp('10.0.0.1'), true);
  assert.equal(isPrivateIp('8.8.8.8'), false);
  assert.equal(isPrivateIp('198.18.0.1'), true);
  assert.equal(isPrivateIp('198.19.255.254'), true);
  assert.equal(isPrivateIp('198.20.0.1'), false);
  assert.equal(isPrivateIp('::1'), true);
  // IPv4-mapped IPv6
  assert.equal(isPrivateIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateIp('::ffff:10.0.0.1'), true);
  assert.equal(isPrivateIp('::ffff:8.8.8.8'), false);
  assert.equal(isPrivateIp('::ffff:7f00:1'), true);
  assert.equal(isPrivateIp('0:0:0:0:0:ffff:0a00:0001'), true);
  assert.equal(isPrivateIp('::ffff:808:808'), false);
  assert.equal(isPrivateIp('fe90::1'), true);
  assert.equal(isPrivateIp('febf::1'), true);
  assert.equal(isPrivateIp('fc00::1'), true);
  assert.equal(isPrivateIp('fd00::1'), true);
  assert.equal(isPrivateIp('ff02::1'), true);
  assert.equal(isPrivateIp('2001:db8::1'), true);
  assert.equal(isPrivateIp('2001:1::4'), true);
  assert.equal(isPrivateIp('2001:100::1'), true);
  assert.equal(isPrivateIp('2002:0a00:0001::1'), true);
  assert.equal(isPrivateIp('64:ff9b::a00:1'), true);
  assert.equal(isPrivateIp('4000::1'), true);
  assert.equal(isPrivateIp('2001:4860:4860::8888'), false);
  assert.equal(isPrivateIp('2002:0808:0808::1'), false);
  assert.equal(isPrivateIp('64:ff9b::808:808'), false);
  assert.equal(isPrivateIp('2001:20::1'), false);
  assert.equal(isPrivateIp('2001:1::1'), false);
  assert.equal(isPrivateIp('2001:3::1'), false);
  assert.equal(isPrivateIp('2001:4:112::1'), false);
  assert.equal(isPrivateIp('2001:30::1'), false);
});

test('cachedJson hashes the complete logical key before using Redis', async () => {
  resetScannerState();
  const previousUrl = process.env.UPSTASH_REDIS_REST_URL;
  const previousToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  const originalFetch = globalThis.fetch;
  process.env.UPSTASH_REDIS_REST_URL = 'https://redis.example';
  process.env.UPSTASH_REDIS_REST_TOKEN = 'test-token';

  const values = new Map<string, string>();
  const writtenKeys: string[] = [];
  globalThis.fetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
    const [command] = JSON.parse(String(init?.body)) as unknown[][];
    const [verb, key, value] = command as [string, string, string?];
    if (verb === 'GET') return Response.json([{ result: values.get(key) ?? null }]);
    if (verb === 'SET' && value !== undefined) {
      values.set(key, value);
      writtenKeys.push(key);
      return Response.json([{ result: 'OK' }]);
    }
    throw new Error(`Unexpected Redis command: ${verb}`);
  }) as typeof fetch;

  try {
    const sharedPrefix = `provider:${'a'.repeat(240)}`;
    const first = await cachedJson(`${sharedPrefix}:one`, 60_000, async () => ({ source: 'one' }));
    const second = await cachedJson(`${sharedPrefix}:two`, 60_000, async () => ({ source: 'two' }));
    assert.deepEqual(first, { source: 'one' });
    assert.deepEqual(second, { source: 'two' });
    assert.equal(new Set(writtenKeys).size, 2, 'distinct complete keys must use distinct Redis entries');
    assert.ok(writtenKeys.every((key) => /^cyberkit:cache:sha256:[A-Za-z0-9_-]{43}$/.test(key)));
  } finally {
    globalThis.fetch = originalFetch;
    if (previousUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = previousUrl;
    if (previousToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = previousToken;
    resetScannerState();
  }
});

test('clientIpFromRequest ignores proxy headers unless explicitly trusted', () => {
  const previous = process.env.CYBERKIT_TRUST_PROXY_HEADERS;
  delete process.env.CYBERKIT_TRUST_PROXY_HEADERS;
  const request = new Request('http://localhost', {
    headers: { 'x-forwarded-for': '8.8.8.8' },
  });
  // Without a trusted proxy the client address is unknowable, so every caller
  // falls into one bucket. The name says so rather than implying a real address.
  assert.equal(clientIpFromRequest(request), 'shared');

  process.env.CYBERKIT_TRUST_PROXY_HEADERS = 'true';
  assert.equal(clientIpFromRequest(request), '8.8.8.8');

  // A forged or absent header must not silently become an identity.
  const noHeaders = new Request('http://localhost');
  assert.equal(clientIpFromRequest(noHeaders), 'shared');
  const bogus = new Request('http://localhost', { headers: { 'x-forwarded-for': 'not-an-ip' } });
  assert.equal(clientIpFromRequest(bogus), 'shared');

  if (previous === undefined) delete process.env.CYBERKIT_TRUST_PROXY_HEADERS;
  else process.env.CYBERKIT_TRUST_PROXY_HEADERS = previous;
});

test('clientIpFromRequest prefers the first x-forwarded-for hop and falls back', () => {
  const previous = process.env.CYBERKIT_TRUST_PROXY_HEADERS;
  process.env.CYBERKIT_TRUST_PROXY_HEADERS = 'true';
  try {
    const chained = new Request('http://localhost', {
      headers: { 'x-forwarded-for': '203.0.113.9, 10.0.0.1, 172.16.0.1' },
    });
    assert.equal(clientIpFromRequest(chained), '203.0.113.9');

    const realIp = new Request('http://localhost', { headers: { 'x-real-ip': '198.51.100.4' } });
    assert.equal(clientIpFromRequest(realIp), '198.51.100.4');

    const cloudflare = new Request('http://localhost', { headers: { 'cf-connecting-ip': '198.51.100.5' } });
    assert.equal(clientIpFromRequest(cloudflare), '198.51.100.5');
  } finally {
    if (previous === undefined) delete process.env.CYBERKIT_TRUST_PROXY_HEADERS;
    else process.env.CYBERKIT_TRUST_PROXY_HEADERS = previous;
  }
});

test('consumeRateLimit enforces limits asynchronously', async () => {
  const request = new Request('http://localhost');
  const options = {
    endpoint: `test-${crypto.randomUUID()}`,
    ipLimit: 1,
    targetLimit: 100,
    windowMs: 60_000,
  };

  assert.equal((await consumeRateLimit(request, 'example.com', options)).limited, false);
  const second = await consumeRateLimit(request, 'example.com', options);
  assert.equal(second.limited, true);
  assert.equal(second.retryAfter > 0, true);
});

test('fetchPublicHttp blocks redirects to private IP targets', async () => {
  const originalLookup = dns.promises.lookup;
  const originalRequest = http.request;

  dns.promises.lookup = (async (hostname: string) => {
    if (hostname === 'public.example') {
      return [{ address: '93.184.216.34', family: 4 }];
    }
    return (originalLookup as (host: string, options: dns.LookupAllOptions) => Promise<dns.LookupAddress[]>)(
      hostname,
      { all: true, verbatim: true }
    );
  }) as unknown as typeof dns.promises.lookup;

  http.request = ((options: http.RequestOptions, callback?: (res: http.IncomingMessage) => void) => {
    const request = new EventEmitter() as http.ClientRequest;
    request.write = (() => true) as http.ClientRequest['write'];
    request.end = (() => {
      const response = new EventEmitter() as http.IncomingMessage;
      response.statusCode = 302;
      response.statusMessage = 'Found';
      response.headers = { location: 'http://127.0.0.1/admin' };
      process.nextTick(() => {
        callback?.(response);
        response.emit('end');
      });
      return request;
    }) as http.ClientRequest['end'];
    request.destroy = (() => request) as http.ClientRequest['destroy'];
    request.setTimeout = (() => request) as http.ClientRequest['setTimeout'];
    return request;
  }) as typeof http.request;

  try {
    await assert.rejects(
      fetchPublicHttp(new URL('http://public.example/start')),
      (error: unknown) =>
        error instanceof PublicTargetError &&
        error.message.includes('Private, loopback, link-local, multicast, and metadata IP targets are not allowed')
    );
  } finally {
    dns.promises.lookup = originalLookup;
    http.request = originalRequest;
  }
});

test('fetchPublicHttp blocks encoded IPs', async () => {
  // Decimal IP for 127.0.0.1 is 2130706433
  await assert.rejects(
    fetchPublicHttp(new URL('http://2130706433')),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.message.includes('Private, loopback, link-local, multicast, and metadata IP targets are not allowed')
  );
  // Hex IP for 127.0.0.1 is 0x7f000001
  await assert.rejects(
    fetchPublicHttp(new URL('http://0x7f000001')),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.message.includes('Private, loopback, link-local, multicast, and metadata IP targets are not allowed')
  );
  // WHATWG URL parsing canonicalizes the dotted mapped form to ::ffff:7f00:1.
  await assert.rejects(
    fetchPublicHttp(new URL('http://[::ffff:127.0.0.1]')),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.message.includes('Private, loopback, link-local, multicast, and metadata IP targets are not allowed')
  );
  await assert.rejects(fetchPublicHttp(new URL('http://[fe90::1]')), PublicTargetError);
  await assert.rejects(fetchPublicHttp(new URL('http://[ff02::1]')), PublicTargetError);
});

test('fetchPublicHttp blocks mixed public/private DNS records', async () => {
  const originalLookup = dns.promises.lookup;
  dns.promises.lookup = (async (hostname: string) => {
    if (hostname === 'mixed.example') {
      return [
        { address: '93.184.216.34', family: 4 },
        { address: '127.0.0.1', family: 4 } // Mixed!
      ];
    }
    return (originalLookup as (host: string, options: dns.LookupAllOptions) => Promise<dns.LookupAddress[]>)(
      hostname,
      { all: true, verbatim: true }
    );
  }) as unknown as typeof dns.promises.lookup;

  try {
    await assert.rejects(
      fetchPublicHttp(new URL('http://mixed.example')),
      (error: unknown) =>
        error instanceof PublicTargetError &&
        error.message.includes('Resolved address is private')
    );
  } finally {
    dns.promises.lookup = originalLookup;
  }
});

test('fetchPublicHttpWithRedirects enforces redirect limits', async () => {
  const originalLookup = dns.promises.lookup;
  const originalRequest = http.request;

  dns.promises.lookup = (async (hostname: string) => {
    if (hostname === 'public.example') {
      return [{ address: '93.184.216.34', family: 4 }];
    }
    return (originalLookup as (host: string, options: dns.LookupAllOptions) => Promise<dns.LookupAddress[]>)(
      hostname,
      { all: true, verbatim: true }
    );
  }) as unknown as typeof dns.promises.lookup;

  http.request = ((options: http.RequestOptions, callback?: (res: http.IncomingMessage) => void) => {
    const request = new EventEmitter() as http.ClientRequest;
    request.write = (() => true) as http.ClientRequest['write'];
    request.end = (() => {
      const response = new EventEmitter() as http.IncomingMessage;
      response.statusCode = 302;
      response.statusMessage = 'Found';
      response.headers = { location: '/next-hop' };
      process.nextTick(() => {
        callback?.(response);
        response.emit('end');
      });
      return request;
    }) as http.ClientRequest['end'];
    request.destroy = (() => request) as http.ClientRequest['destroy'];
    request.setTimeout = (() => request) as http.ClientRequest['setTimeout'];
    return request;
  }) as typeof http.request;

  try {
    await assert.rejects(
      fetchPublicHttpWithRedirects(new URL('http://public.example/start'), {}, 5_000, 1),
      (error: unknown) =>
        error instanceof PublicTargetError &&
        error.code === 'TOO_MANY_REDIRECTS'
    );
  } finally {
    dns.promises.lookup = originalLookup;
    http.request = originalRequest;
  }
});

test('fetchPublicHttp aborts an oversized response while streaming', async () => {
  const originalLookup = dns.promises.lookup;
  const originalHttpsRequest = https.request;
  let bytesPushed = 0;
  let destroyed = false;

  dns.promises.lookup = (async () => [
    { address: '93.184.216.34', family: 4 },
  ]) as unknown as typeof dns.promises.lookup;

  https.request = ((options: https.RequestOptions, callback?: (res: http.IncomingMessage) => void) => {
    const request = new EventEmitter() as http.ClientRequest;
    request.write = (() => true) as http.ClientRequest['write'];
    request.setTimeout = (() => request) as http.ClientRequest['setTimeout'];
    request.destroy = (() => {
      destroyed = true;
      return request;
    }) as http.ClientRequest['destroy'];
    request.end = (() => {
      const response = new EventEmitter() as http.IncomingMessage;
      response.statusCode = 200;
      response.statusMessage = 'OK';
      // No content-length, so only the streaming guard can stop this.
      response.headers = { 'content-type': 'text/html' };
      response.destroy = (() => response) as http.IncomingMessage['destroy'];
      process.nextTick(() => {
        callback?.(response);
        // Emit far more than the cap in 256KB chunks.
        const chunk = Buffer.alloc(256 * 1024, 0x41);
        for (let index = 0; index < 40; index += 1) {
          bytesPushed += chunk.byteLength;
          response.emit('data', chunk);
        }
        response.emit('end');
      });
      return request;
    }) as http.ClientRequest['end'];
    return request;
  }) as typeof https.request;

  try {
    await assert.rejects(
      () => fetchPublicHttp(new URL('https://huge.example.com')),
      (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, /exceeds limit/i);
        return true;
      }
    );
    assert.equal(destroyed, true, 'the request must be destroyed once the cap is hit');
    // 40 x 256KB is 10MB. Rejecting mid-stream means we stopped well before that.
    assert.ok(bytesPushed >= 10 * 1024 * 1024, 'fixture should offer far more than the cap');
  } finally {
    dns.promises.lookup = originalLookup;
    https.request = originalHttpsRequest;
  }
});

test('fetchPublicHttp rejects an oversized content-length before reading a byte', async () => {
  const originalLookup = dns.promises.lookup;
  const originalHttpsRequest = https.request;
  let dataEmitted = false;

  dns.promises.lookup = (async () => [
    { address: '93.184.216.34', family: 4 },
  ]) as unknown as typeof dns.promises.lookup;

  https.request = ((options: https.RequestOptions, callback?: (res: http.IncomingMessage) => void) => {
    const request = new EventEmitter() as http.ClientRequest;
    request.write = (() => true) as http.ClientRequest['write'];
    request.setTimeout = (() => request) as http.ClientRequest['setTimeout'];
    request.destroy = (() => request) as http.ClientRequest['destroy'];
    request.end = (() => {
      const response = new EventEmitter() as http.IncomingMessage;
      response.statusCode = 200;
      response.statusMessage = 'OK';
      response.headers = { 'content-type': 'text/html', 'content-length': String(50 * 1024 * 1024) };
      response.destroy = (() => response) as http.IncomingMessage['destroy'];
      process.nextTick(() => {
        callback?.(response);
        dataEmitted = true;
        response.emit('data', Buffer.alloc(16));
        response.emit('end');
      });
      return request;
    }) as http.ClientRequest['end'];
    return request;
  }) as typeof https.request;

  try {
    await assert.rejects(() => fetchPublicHttp(new URL('https://declared-huge.example.com')), /exceeds limit/i);
    assert.equal(dataEmitted, true, 'fixture emitted data, proving the header check rejected first');
  } finally {
    dns.promises.lookup = originalLookup;
    https.request = originalHttpsRequest;
  }
});

test('fetchPublicHttp enforces an absolute deadline against trickle responses', async () => {
  const originalLookup = dns.promises.lookup;
  const originalHttpsRequest = https.request;
  let response: http.IncomingMessage | null = null;
  let interval: ReturnType<typeof setInterval> | undefined;
  let requestDestroyed = false;
  let responseDestroyed = false;
  let chunksEmitted = 0;

  dns.promises.lookup = (async () => [
    { address: '93.184.216.34', family: 4 },
  ]) as unknown as typeof dns.promises.lookup;

  https.request = ((_options: https.RequestOptions, callback?: (res: http.IncomingMessage) => void) => {
    const request = new EventEmitter() as http.ClientRequest;
    request.write = (() => true) as http.ClientRequest['write'];
    request.setTimeout = (() => request) as http.ClientRequest['setTimeout'];
    request.destroy = (() => {
      requestDestroyed = true;
      if (interval) clearInterval(interval);
      return request;
    }) as http.ClientRequest['destroy'];
    request.end = (() => {
      response = new EventEmitter() as http.IncomingMessage;
      response.statusCode = 200;
      response.statusMessage = 'OK';
      response.headers = { 'content-type': 'text/plain' };
      response.destroy = (() => {
        responseDestroyed = true;
        if (interval) clearInterval(interval);
        return response as http.IncomingMessage;
      }) as http.IncomingMessage['destroy'];
      process.nextTick(() => {
        callback?.(response as http.IncomingMessage);
        interval = setInterval(() => {
          chunksEmitted += 1;
          response?.emit('data', Buffer.from('x'));
        }, 5);
      });
      return request;
    }) as http.ClientRequest['end'];
    return request;
  }) as typeof https.request;

  try {
    // The deadline is deliberately generous: the assertion below needs several
    // interval ticks to land inside the window, and a 40 ms window starved the
    // event loop under a loaded test run, producing zero or one tick and a
    // spurious failure. What matters is that data keeps arriving while the
    // absolute deadline still fires.
    await assert.rejects(
      () => fetchPublicHttp(new URL('https://trickle.example.com'), {}, 300),
      (error: unknown) => error instanceof PublicTargetError && error.code === 'HTTP_TIMEOUT'
    );
    assert.ok(chunksEmitted > 1, 'the fixture must keep the idle timer active with repeated data');
    assert.equal(responseDestroyed, true, 'the response must be destroyed at the deadline');
    assert.equal(requestDestroyed, true, 'the request must be destroyed at the deadline');
  } finally {
    if (interval) clearInterval(interval);
    dns.promises.lookup = originalLookup;
    https.request = originalHttpsRequest;
  }
});

test('consumeRateLimit enforces a cooldown on the in-memory path', async () => {
  resetScannerState();
  const request = new Request('http://localhost');
  const options = {
    endpoint: `cooldown-mem-${crypto.randomUUID()}`,
    ipLimit: 100,
    targetLimit: 100,
    windowMs: 60_000,
    cooldownMs: 10_000,
  };

  const first = await consumeRateLimit(request, 'example.com', options);
  assert.equal(first.limited, false, 'the first call must pass');

  const second = await consumeRateLimit(request, 'example.com', options);
  assert.equal(second.limited, true, 'a second call inside the cooldown must be refused');
  assert.ok(second.retryAfter > 0);

  // The cooldown is scoped to the hostname, so a different target is unaffected.
  const otherTarget = await consumeRateLimit(request, 'other.example', options);
  assert.equal(otherTarget.limited, false);
});

test('consumeRateLimit enforces a cooldown on the Redis path', async () => {
  // Regression: the cooldown used to write through Redis but read back from the
  // in-memory map, so with Redis configured it never fired at all.
  resetScannerState();
  const previousUrl = process.env.UPSTASH_REDIS_REST_URL;
  const previousToken = process.env.UPSTASH_REDIS_REST_TOKEN;
  process.env.UPSTASH_REDIS_REST_URL = 'https://redis.example';
  process.env.UPSTASH_REDIS_REST_TOKEN = 'test-token';

  const counters = new Map<string, number>();
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    assert.match(String(input), /redis\.example/);
    const commands = JSON.parse(String(init?.body)) as unknown[][];
    const results = commands.map((command) => {
      const [verb, key] = command as [string, string];
      if (verb === 'INCR') {
        const next = (counters.get(key) ?? 0) + 1;
        counters.set(key, next);
        return { result: next };
      }
      if (verb === 'PTTL') return { result: 9_000 };
      return { result: 1 };
    });
    return Response.json(results);
  }) as typeof fetch;

  try {
    const request = new Request('http://localhost');
    const options = {
      endpoint: `cooldown-redis-${crypto.randomUUID()}`,
      ipLimit: 100,
      targetLimit: 100,
      windowMs: 60_000,
      cooldownMs: 10_000,
    };

    const first = await consumeRateLimit(request, 'example.com', options);
    assert.equal(first.limited, false, 'the first call must pass');

    const second = await consumeRateLimit(request, 'example.com', options);
    assert.equal(second.limited, true, 'the cooldown must fire even when Redis is configured');
    assert.ok(second.retryAfter > 0);

    // Confirms the cooldown really went through Redis rather than memory.
    assert.ok(
      [...counters.keys()].some((key) => key.startsWith('cyberkit:rate:')),
      'cooldown must use the Redis rate keyspace'
    );
  } finally {
    globalThis.fetch = originalFetch;
    if (previousUrl === undefined) delete process.env.UPSTASH_REDIS_REST_URL;
    else process.env.UPSTASH_REDIS_REST_URL = previousUrl;
    if (previousToken === undefined) delete process.env.UPSTASH_REDIS_REST_TOKEN;
    else process.env.UPSTASH_REDIS_REST_TOKEN = previousToken;
    resetScannerState();
  }
});

test('outbound port allowlist rejects service ports and honours configuration', () => {
  const previous = process.env.CYBERKIT_ALLOWED_OUTBOUND_PORTS;
  delete process.env.CYBERKIT_ALLOWED_OUTBOUND_PORTS;

  try {
    // Ordinary and alternate HTTP ports stay usable.
    for (const port of [80, 443, 8080, 8443]) {
      assert.equal(assertAllowedOutboundPort(port), port, `port ${port} should be allowed`);
    }

    // Without this list the scanners double as a port prober.
    for (const port of [22, 23, 25, 3306, 5432, 6379, 27017, 9200]) {
      assert.throws(
        () => assertAllowedOutboundPort(port),
        (error: unknown) => {
          assert.ok(error instanceof PublicTargetError);
          assert.equal(error.code, 'PORT_NOT_ALLOWED');
          assert.equal(error.status, 400);
          return true;
        },
        `port ${port} must be rejected`
      );
    }

    process.env.CYBERKIT_ALLOWED_OUTBOUND_PORTS = '443, 9443';
    assert.equal(assertAllowedOutboundPort(9443), 9443);
    assert.throws(() => assertAllowedOutboundPort(8080), /not permitted/i);

    // A malformed override must fall back to the defaults rather than allow all.
    process.env.CYBERKIT_ALLOWED_OUTBOUND_PORTS = 'not-a-port,,';
    assert.equal(assertAllowedOutboundPort(443), 443);
    assert.throws(() => assertAllowedOutboundPort(3306), /not permitted/i);
  } finally {
    if (previous === undefined) delete process.env.CYBERKIT_ALLOWED_OUTBOUND_PORTS;
    else process.env.CYBERKIT_ALLOWED_OUTBOUND_PORTS = previous;
  }
});

test('fetchPublicHttp refuses a target on a disallowed port', async () => {
  const originalLookup = dns.promises.lookup;
  const originalHttpsRequest = https.request;
  let connected = false;

  dns.promises.lookup = (async () => [
    { address: '93.184.216.34', family: 4 },
  ]) as unknown as typeof dns.promises.lookup;
  https.request = (() => {
    connected = true;
    throw new Error('should never open a socket');
  }) as unknown as typeof https.request;

  try {
    await assert.rejects(
      () => fetchPublicHttp(new URL('https://public.example:6379/')),
      /not permitted/i
    );
    assert.equal(connected, false, 'no socket may be opened to a disallowed port');
  } finally {
    dns.promises.lookup = originalLookup;
    https.request = originalHttpsRequest;
  }
});

test('readJsonResponse rejects unexpected content types', async () => {
  const response = new Response('<html>not json</html>', {
    headers: { 'Content-Type': 'text/html' },
  });

  await assert.rejects(
    readJsonResponse(response),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.code === 'UNEXPECTED_CONTENT_TYPE'
  );
});

test('readJsonResponse rejects oversized provider payloads', async () => {
  const response = new Response(`{"blob":"${'a'.repeat(2048)}"}`, {
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': '2059',
    },
  });

  await assert.rejects(
    readJsonResponse(response, { limitBytes: 256 }),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.code === 'RESPONSE_TOO_LARGE'
  );
});

test('readTextResponse rejects unexpected content types', async () => {
  const response = new Response('PK\x03\x04', {
    headers: { 'Content-Type': 'application/octet-stream' },
  });

  await assert.rejects(
    readTextResponse(response, { allowedContentTypes: [/text\/plain/i] }),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.code === 'UNEXPECTED_CONTENT_TYPE'
  );
});

test('readTextResponse rejects oversized decompressed bodies', async () => {
  const response = new Response('A'.repeat(2048), {
    headers: {
      'Content-Type': 'text/plain',
      'Content-Length': '2048',
    },
  });

  await assert.rejects(
    readTextResponse(response, { allowedContentTypes: [/text\/plain/i], limitBytes: 256 }),
    (error: unknown) =>
      error instanceof PublicTargetError &&
      error.code === 'RESPONSE_TOO_LARGE'
  );
});
