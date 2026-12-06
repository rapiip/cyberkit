import { NextResponse } from 'next/server';
import dns from 'dns';
import net from 'net';
import {
  cachedJson,
  consumeRateLimit,
  errorResponse,
  isPrivateIp,
  jsonError,
  normalizeHostname,
  parseJsonBody,
  rateLimitResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';

const dnsPromises = dns.promises;
const DKIM_SELECTORS = ['default', 'selector1', 'selector2', 'google', 'k1', 'dkim', 'mail', 's1', 's2'] as const;

type SupportedRecord = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'NS' | 'CAA' | 'SOA' | 'PTR';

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

const DNS_EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME', 'NXDOMAIN', 'NOTFOUND']);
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

async function withDnsTimeout<T>(operation: Promise<T>) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      reject(Object.assign(new Error('DNS query timed out'), { code: 'ETIMEOUT' }));
    }, TIMEOUTS.dnsRdapMs);
    timer.unref?.();
  });
  try {
    return await Promise.race([operation, timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

async function queryRawRecord(
  hostname: string,
  type: SupportedRecord,
  validatedAddresses: string[],
  useFallback = false
): Promise<unknown> {
  const resolver = useFallback ? getFallbackResolver() : dnsPromises;
  switch (type) {
    case 'A':
      return await withDnsTimeout(resolver.resolve4(hostname, { ttl: true }));
    case 'AAAA':
      return await withDnsTimeout(resolver.resolve6(hostname, { ttl: true }));
    case 'CNAME':
      return await withDnsTimeout(resolver.resolveCname(hostname));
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
      // Reuse already-validated public IP (preventing DNS rebinding TOCTOU before reverse lookup).
      const targetIp = net.isIP(hostname) ? hostname : validatedAddresses[0];
      if (!targetIp || isPrivateIp(targetIp)) return [];
      return await withDnsTimeout(resolver.reverse(targetIp));
    }
  }
}

async function queryRecord(
  hostname: string,
  type: SupportedRecord,
  validatedAddresses: string[]
): Promise<QueryOutcome> {
  let lastError = 'Lookup failed';
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const raw = await queryRawRecord(hostname, type, validatedAddresses, attempt > 0);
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
      lastError = 'DNS lookup failed';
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

async function resolveRecord(
  hostname: string,
  type: SupportedRecord,
  validatedAddresses: string[]
): Promise<RecordResult> {
  const timestamp = new Date().toISOString();
  let outcome: QueryOutcome;
  try {
    outcome = await cachedJson(`dns:v3:${hostname}:${type}`, 60_000, () =>
      queryRecord(hostname, type, validatedAddresses)
    );
  } catch {
    return {
      type,
      provider: 'Node.js resolver',
      timestamp,
      confidence: 'low',
      ttl: null,
      unavailable: true,
      values: [],
      error: `DNS ${type} lookup failed`,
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
    // RFC 7208: multi-string TXT chunks must be concatenated directly without inserting spaces.
    values: values.map((value) => (Array.isArray(value) ? value.join('') : value)),
    ...(nullMx ? { nullMx: true } : {}),
  };
}

function countSpfLookups(spf: string): number {
  const mechanisms = spf.match(/\b(?:include:|a\b|mx\b|ptr\b|exists:|redirect=)/gi);
  return mechanisms ? mechanisms.length : 0;
}

function parseDmarcPolicy(dmarc: string | null): string | null {
  if (!dmarc) return null;
  const match = /\bp\s*=\s*(none|quarantine|reject)\b/i.exec(dmarc);
  return match ? match[1].toLowerCase() : null;
}

async function resolveEmailControls(hostname: string, txtResult: RecordResult) {
  const [dmarc, dkim, mtaSts, bimi] = await Promise.all([
    resolveRecord(`_dmarc.${hostname}`, 'TXT', []).catch(() => ({
      type: 'TXT' as const,
      provider: 'Node.js resolver',
      timestamp: new Date().toISOString(),
      confidence: 'low' as const,
      ttl: null,
      unavailable: true,
      values: [] as unknown[],
    })),
    Promise.all(
      DKIM_SELECTORS.map(async (selector) => ({
        selector,
        result: await resolveRecord(`${selector}._domainkey.${hostname}`, 'TXT', []),
      }))
    ),
    resolveRecord(`_mta-sts.${hostname}`, 'TXT', []).catch(() => null),
    resolveRecord(`default._bimi.${hostname}`, 'TXT', []).catch(() => null),
  ]);

  const txtValues = txtResult.values.map((value) => String(value));
  const spfRecords = txtValues.filter((value) => /^v=spf1\b/i.test(value));
  const spf = spfRecords[0] || null;
  const dmarcValue =
    dmarc.values.map((value) => String(value)).find((value) => /^v=dmarc1\b/i.test(value)) || null;
  const activeDkimSelectors = dkim
    .filter((entry) => entry.result.values.some((value) => String(value).includes('v=DKIM1')))
    .map((entry) => entry.selector);
  const mtaStsValue =
    mtaSts?.values.map((value) => String(value)).find((value) => /^v=STSv1\b/i.test(value)) || null;
  const bimiValue =
    bimi?.values.map((value) => String(value)).find((value) => /^v=BIMI1\b/i.test(value)) || null;

  return {
    spf: {
      value: spf,
      records: spfRecords,
      present: Boolean(spf),
      verified: !txtResult.unavailable,
      lookupCount: spf ? countSpfLookups(spf) : 0,
      allQualifier: spf ? (/([~+? -])all\b/i.exec(spf)?.[0]?.trim() ?? null) : null,
    },
    dmarc: {
      value: dmarcValue,
      present: Boolean(dmarcValue),
      verified: !dmarc.unavailable,
      policy: parseDmarcPolicy(dmarcValue),
    },
    dkim: {
      selectorsChecked: Array.from(DKIM_SELECTORS),
      selectorsFound: activeDkimSelectors,
      present: activeDkimSelectors.length > 0,
      verified: dkim.every((entry) => !entry.result.unavailable),
    },
    mtaSts: {
      value: mtaStsValue,
      present: Boolean(mtaStsValue),
    },
    bimi: {
      value: bimiValue,
      present: Boolean(bimiValue),
    },
  };
}

async function evaluateFcrdns(validatedAddresses: string[], ptrValues: unknown[]) {
  const ptrHosts = ptrValues.map((value) => String(value).replace(/\.$/, '').toLowerCase()).filter(Boolean);
  if (validatedAddresses.length === 0 || ptrHosts.length === 0) {
    return {
      checkedIps: validatedAddresses,
      ptrHosts,
      confirmed: false,
      matches: [] as Array<{ ptr: string; forwardIps: string[]; matched: boolean }>,
    };
  }
  const ipSet = new Set(validatedAddresses.map((ip) => ip.toLowerCase()));
  const matches = await Promise.all(
    ptrHosts.slice(0, 5).map(async (ptr) => {
      const [aRes, aaaaRes] = await Promise.all([
        resolveRecord(ptr, 'A', []),
        resolveRecord(ptr, 'AAAA', []),
      ]);
      const forwardIps = [
        ...aRes.values.map((entry) =>
          typeof entry === 'object' && entry !== null && 'address' in entry
            ? String((entry as { address: unknown }).address)
            : String(entry)
        ),
        ...aaaaRes.values.map((entry) =>
          typeof entry === 'object' && entry !== null && 'address' in entry
            ? String((entry as { address: unknown }).address)
            : String(entry)
        ),
      ].map((ip) => ip.toLowerCase());
      return {
        ptr,
        forwardIps,
        matched: forwardIps.some((ip) => ipSet.has(ip)),
      };
    })
  );
  return {
    checkedIps: validatedAddresses,
    ptrHosts,
    confirmed: matches.some((entry) => entry.matched),
    matches,
  };
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ hostname?: unknown; includeFcrdns?: unknown; includeCname?: unknown }>(
      request
    );
    if (typeof body.hostname !== 'string' || !body.hostname.trim()) {
      return errorResponse('Invalid hostname provided', 400, 'INVALID_HOSTNAME');
    }

    const normalizedHost = normalizeHostname(body.hostname);
    const rate = await consumeRateLimit(request, normalizedHost, {
      endpoint: 'dns',
      ipLimit: 45,
      targetLimit: 15,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const validatedAddresses = await resolveAndBlockPrivateIp(normalizedHost);
    const baseTypes: SupportedRecord[] = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CAA', 'SOA', 'PTR'];
    const recordTypes: SupportedRecord[] =
      body.includeCname === true ? [...baseTypes, 'CNAME'] : baseTypes;

    const results = await Promise.all(
      recordTypes.map((type) => resolveRecord(normalizedHost, type, validatedAddresses))
    );
    const recordMap = Object.fromEntries(results.map((result) => [result.type, result])) as Record<
      string,
      RecordResult
    >;

    const [controls, fcrdns] = await Promise.all([
      resolveEmailControls(normalizedHost, recordMap.TXT),
      body.includeFcrdns === true
        ? evaluateFcrdns(validatedAddresses, recordMap.PTR?.values ?? [])
        : Promise.resolve(undefined),
    ]);

    const partial = results.some((result) => result.unavailable);

    return NextResponse.json({
      success: true,
      provider: 'Node.js resolver',
      hostname: normalizedHost,
      resolvedAddresses: validatedAddresses,
      timestamp: new Date().toISOString(),
      partial,
      records: recordMap,
      helpers: controls,
      ...(fcrdns ? { fcrdns } : {}),
    });
  } catch (error) {
    return jsonError(error);
  }
}
