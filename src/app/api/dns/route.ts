import { NextResponse } from 'next/server';
import dns from 'dns';
import net from 'net';
import {
  assertPublicHostname,
  cachedJson,
  consumeRateLimit,
  errorResponse,
  jsonError,
  parseJsonBody,
  rateLimitResponse,
  TIMEOUTS,
} from '@/lib/server/scanner';

const dnsPromises = dns.promises;
const DKIM_SELECTORS = ['default', 'selector1', 'selector2', 'google', 'k1', 'dkim'] as const;

type SupportedRecord = 'A' | 'AAAA' | 'MX' | 'TXT' | 'NS' | 'CAA' | 'SOA' | 'PTR';

interface RecordResult {
  type: SupportedRecord;
  provider: string;
  timestamp: string;
  confidence: 'high' | 'medium' | 'low';
  ttl: number | null;
  unavailable: boolean;
  values: unknown[];
  error?: string;
  /** RFC 7505 null MX: the domain explicitly accepts no mail. */
  nullMx?: boolean;
}

/**
 * Authoritative "no such record" answers. ENODATA means the name exists but the
 * queried type does not; ENOTFOUND/NXDOMAIN means no name at all. Both are valid
 * empty answers, not lookup failures, so they must not raise `partial`.
 */
const DNS_EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME', 'NXDOMAIN', 'NOTFOUND']);

/** Transient resolver faults worth one retry before reporting a failure. */
const DNS_TRANSIENT_CODES = new Set(['ETIMEOUT', 'ESERVFAIL', 'EREFUSED', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET']);

function dnsErrorCode(error: unknown): string {
  const code = (error as { code?: unknown } | null | undefined)?.code;
  return typeof code === 'string' ? code.toUpperCase() : '';
}

function delay(ms: number) {
  return new Promise<void>((resolve) => {
    const timer = setTimeout(resolve, ms);
    timer.unref?.();
  });
}

/**
 * Public recursive resolvers used only as a fallback when the deployment's own
 * resolver fails transiently. A broken or rate-limited system resolver should
 * not make every TXT lookup look like a missing SPF record.
 */
const PUBLIC_DNS_SERVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9'];

let fallbackResolver: dns.promises.Resolver | undefined;

function getFallbackResolver() {
  if (!fallbackResolver) {
    fallbackResolver = new dns.promises.Resolver({ timeout: TIMEOUTS.dnsRdapMs, tries: 2 });
    fallbackResolver.setServers(PUBLIC_DNS_SERVERS);
  }
  return fallbackResolver;
}

type QueryOutcome =
  | { kind: 'ok'; values: unknown[]; provider: string }
  | { kind: 'empty'; provider: string };

async function queryRawRecord(hostname: string, type: SupportedRecord, useFallback = false): Promise<unknown> {
  const resolver = useFallback ? getFallbackResolver() : dnsPromises;
  switch (type) {
    case 'A':
      return await withDnsTimeout(resolver.resolve4(hostname, { ttl: true }));
    case 'AAAA':
      return await withDnsTimeout(resolver.resolve6(hostname, { ttl: true }));
    case 'MX':
      return await withDnsTimeout(resolver.resolveMx(hostname));
    case 'TXT':
      return await withDnsTimeout(resolver.resolveTxt(hostname));
    case 'NS':
      return await withDnsTimeout(resolver.resolveNs(hostname));
    case 'CAA':
      return await withDnsTimeout(resolver.resolveCaa(hostname));
    case 'SOA':
      return [await withDnsTimeout(resolver.resolveSoa(hostname))];
    case 'PTR': {
      if (useFallback) {
        const fallback = getFallbackResolver();
        if (net.isIP(hostname)) return await withDnsTimeout(fallback.reverse(hostname));
        let address: string;
        try {
          address = (await withDnsTimeout(fallback.resolve4(hostname)))[0];
        } catch (error) {
          if (!DNS_EMPTY_CODES.has(dnsErrorCode(error))) throw error;
          address = (await withDnsTimeout(fallback.resolve6(hostname)))[0];
        }
        if (!address) return [];
        return await withDnsTimeout(fallback.reverse(address));
      }
      const lookup = await withDnsTimeout(dnsPromises.lookup(hostname));
      return await withDnsTimeout(dnsPromises.reverse(lookup.address));
    }
  }
  throw new Error('Unsupported record type');
}

/**
 * Resolves one record type, retrying a transient fault once and reporting an
 * authoritative empty answer as success with no values.
 */
async function queryRecord(hostname: string, type: SupportedRecord): Promise<QueryOutcome> {
  let lastError = 'Lookup failed';
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const raw = await queryRawRecord(hostname, type, attempt > 0);
      return {
        kind: 'ok',
        values: Array.isArray(raw) ? raw : [raw],
        provider: attempt > 0 ? 'Public DNS fallback (Cloudflare, Google, Quad9)' : 'Node.js resolver',
      };
    } catch (error) {
      const code = dnsErrorCode(error);
      if (DNS_EMPTY_CODES.has(code)) {
        return {
          kind: 'empty',
          provider: attempt > 0 ? 'Public DNS fallback (Cloudflare, Google, Quad9)' : 'Node.js resolver',
        };
      }
      lastError = error instanceof Error ? error.message : 'Lookup failed';
      if (attempt === 0 && DNS_TRANSIENT_CODES.has(code)) {
        await delay(150);
        continue;
      }
      throw error;
    }
  }
  throw new Error(lastError);
}

function extractTtl(values: unknown): number | null {
  if (!Array.isArray(values) || values.length === 0) return null;
  const first = values[0];
  if (!first || typeof first !== 'object') return null;
  if (!('ttl' in first)) return null;
  const ttl = (first as { ttl?: unknown }).ttl;
  return typeof ttl === 'number' && Number.isFinite(ttl) ? ttl : null;
}

async function withDnsTimeout<T>(operation: Promise<T>) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error('DNS query timed out'), { code: 'ETIMEOUT' }));
    }, TIMEOUTS.dnsRdapMs);
  });
  try {
    return await Promise.race([operation, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function resolveRecord(hostname: string, type: SupportedRecord): Promise<RecordResult> {
  const timestamp = new Date().toISOString();
  let outcome: QueryOutcome;
  try {
    // cachedJson stores only fulfilled results. Throw on resolver failures so a
    // transient outage does not poison the one-minute cache for this record.
    outcome = await cachedJson(`dns:v2:${hostname}:${type}`, 60_000, () => queryRecord(hostname, type));
  } catch (error) {
    return {
      type,
      provider: 'Node.js resolver',
      timestamp,
      confidence: 'low',
      ttl: null,
      unavailable: true,
      values: [],
      error: error instanceof Error ? error.message : 'Lookup failed',
    };
  }

  const values = outcome.kind === 'empty' ? [] : outcome.values;
  const ttl = extractTtl(values);
  const nullMx =
    type === 'MX' &&
    values.length === 1 &&
    typeof values[0] === 'object' &&
    values[0] !== null &&
    (values[0] as { exchange?: unknown; priority?: unknown }).exchange === '' &&
    (values[0] as { exchange?: unknown; priority?: unknown }).priority === 0;

  return {
    type,
    provider: outcome.provider,
    timestamp,
    confidence: values.length ? 'high' : 'low',
    ttl,
    unavailable: false,
    values: values.map((value) => Array.isArray(value) ? value.join(' ') : value),
    ...(nullMx ? { nullMx: true } : {}),
  };
}

async function resolveEmailControls(hostname: string) {
  const [txt, dmarc, dkim] = await Promise.all([
    resolveRecord(hostname, 'TXT'),
    resolveRecord(`_dmarc.${hostname}`, 'TXT').catch(() => ({
      type: 'TXT',
      provider: 'Node.js resolver',
      timestamp: new Date().toISOString(),
      confidence: 'low' as const,
      ttl: null,
      unavailable: true,
      values: [],
    })),
    Promise.all(
      DKIM_SELECTORS.map(async (selector) => ({
        selector,
        result: await resolveRecord(`${selector}._domainkey.${hostname}`, 'TXT'),
      }))
    ),
  ]);

  const txtValues = txt.values.map((value) => String(value));
  const spf = txtValues.find((value) => value.toLowerCase().startsWith('v=spf1')) || null;
  const dmarcValue = dmarc.values.map((value) => String(value)).find((value) => value.toLowerCase().startsWith('v=dmarc1')) || null;
  const activeDkimSelectors = dkim
    .filter((entry) => entry.result.values.some((value) => String(value).includes('v=DKIM1')))
    .map((entry) => entry.selector);

  return {
    spf: { value: spf, present: Boolean(spf), verified: !txt.unavailable },
    dmarc: { value: dmarcValue, present: Boolean(dmarcValue), verified: !dmarc.unavailable },
    dkim: {
      selectorsChecked: Array.from(DKIM_SELECTORS),
      selectorsFound: activeDkimSelectors,
      present: activeDkimSelectors.length > 0,
      verified: dkim.every((entry) => !entry.result.unavailable),
    },
  };
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ hostname?: unknown }>(request);
    if (typeof body.hostname !== 'string' || !body.hostname.trim()) {
      return errorResponse('Invalid hostname provided', 400, 'INVALID_HOSTNAME');
    }

    const hostname = await assertPublicHostname(body.hostname);
    const rate = await consumeRateLimit(request, hostname, {
      endpoint: 'dns',
      ipLimit: 45,
      targetLimit: 15,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const recordTypes: SupportedRecord[] = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA', 'SOA', 'PTR'];
    const results = await Promise.all(recordTypes.map((type) => resolveRecord(hostname, type)));
    const controls = await resolveEmailControls(hostname);
    const partial = results.some((result) => result.unavailable);

    return NextResponse.json({
      success: true,
      provider: 'Node.js resolver',
      hostname,
      timestamp: new Date().toISOString(),
      partial,
      records: Object.fromEntries(results.map((result) => [result.type, result])),
      helpers: controls,
    });
  } catch (error) {
    return jsonError(error);
  }
}
