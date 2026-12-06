import { NextResponse } from 'next/server';
import dns from 'dns';
import {
  assertPublicHostname,
  cachedJson,
  consumeRateLimit,
  errorResponse,
  fetchWithRetry,
  jsonError,
  normalizeHostname,
  parseJsonBody,
  rateLimitResponse,
  readJsonResponse,
  TIMEOUTS,
} from '@/lib/server/scanner';

const dnsPromises = dns.promises;
const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'CAA'] as const;
const DEFAULT_DNS_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'NS', 'CAA'] as const;
type DnsType = (typeof DNS_TYPES)[number];

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohJsonResponse {
  Status: number;
  TC: boolean;
  RA: boolean;
  AD: boolean;
  Answer?: DohAnswer[];
  Comment?: string;
}

const isDnsType = (value: unknown): value is DnsType =>
  typeof value === 'string' && DNS_TYPES.includes(value.toUpperCase() as DnsType);

const DNS_EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME', 'NXDOMAIN', 'NOTFOUND']);
const DNS_TRANSIENT_CODES = new Set(['ETIMEOUT', 'ESERVFAIL', 'EREFUSED', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET']);
const PUBLIC_DNS_SERVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9'];
let fallbackResolver: dns.promises.Resolver | undefined;

function getFallbackResolver() {
  if (!fallbackResolver) {
    fallbackResolver = new dns.promises.Resolver({ timeout: TIMEOUTS.dnsRdapMs, tries: 2 });
    fallbackResolver.setServers(PUBLIC_DNS_SERVERS);
  }
  return fallbackResolver;
}

function dnsErrorCode(error: unknown): string {
  const code = (error as { code?: unknown } | null | undefined)?.code;
  return typeof code === 'string' ? code.toUpperCase() : '';
}

async function withDnsTimeout<T>(operation: Promise<T>): Promise<T> {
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

async function queryDohProvider(
  providerId: 'google' | 'cloudflare' | 'quad9',
  providerLabel: string,
  baseUrl: string,
  hostname: string,
  type: DnsType
) {
  return cachedJson(`doh:${providerId}:${hostname}:${type}`, 5 * 60_000, async () => {
    const url = new URL(baseUrl);
    url.searchParams.set('name', hostname);
    url.searchParams.set('type', type);
    url.searchParams.set('do', '1');
    const response = await fetchWithRetry(
      url,
      { headers: { Accept: 'application/dns-json', 'User-Agent': 'CyberKit/1.0' } },
      TIMEOUTS.dnsRdapMs
    );
    if (!response.ok) throw new Error(`${providerLabel} returned HTTP ${response.status}`);
    const data = await readJsonResponse<DohJsonResponse>(response);
    return {
      provider: providerLabel,
      timestamp: new Date().toISOString(),
      type,
      status: data.Status,
      dnssecAuthenticated: Boolean(data.AD),
      truncated: Boolean(data.TC),
      recursionAvailable: Boolean(data.RA),
      confidence: data.Status === 0 ? 'high' : 'low',
      answers: data.Answer || [],
      comment: data.Comment || '',
      unavailable: false,
    };
  }).catch(() => ({
    provider: providerLabel,
    timestamp: new Date().toISOString(),
    type,
    status: -1,
    dnssecAuthenticated: false,
    truncated: false,
    recursionAvailable: false,
    confidence: 'low',
    answers: [] as DohAnswer[],
    comment: 'DoH lookup failed',
    unavailable: true,
  }));
}

async function queryLocalRaw(hostname: string, type: DnsType, useFallback: boolean) {
  const resolver = useFallback ? getFallbackResolver() : dnsPromises;
  switch (type) {
    case 'A':
      return withDnsTimeout(resolver.resolve4(hostname, { ttl: true }));
    case 'AAAA':
      return withDnsTimeout(resolver.resolve6(hostname, { ttl: true }));
    case 'CNAME':
      return withDnsTimeout(resolver.resolveCname(hostname));
    case 'MX':
      return withDnsTimeout(resolver.resolveMx(hostname));
    case 'TXT':
      return withDnsTimeout(resolver.resolveTxt(hostname));
    case 'NS':
      return withDnsTimeout(resolver.resolveNs(hostname));
    case 'CAA':
      return withDnsTimeout(resolver.resolveCaa(hostname));
  }
}

async function queryLocal(hostname: string, type: DnsType) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const values = await queryLocalRaw(hostname, type, attempt > 0);
      return {
        provider: attempt > 0 ? 'Public DNS fallback (Cloudflare, Google, Quad9)' : 'Node.js resolver',
        timestamp: new Date().toISOString(),
        type,
        confidence: 'medium',
        unavailable: false,
        // RFC 7208: join TXT strings without spaces.
        values: Array.isArray(values)
          ? values.map((value) => (Array.isArray(value) ? value.join('') : value))
          : [],
      };
    } catch (error) {
      const code = dnsErrorCode(error);
      if (DNS_EMPTY_CODES.has(code)) {
        return {
          provider: attempt > 0 ? 'Public DNS fallback (Cloudflare, Google, Quad9)' : 'Node.js resolver',
          timestamp: new Date().toISOString(),
          type,
          confidence: 'low',
          unavailable: false,
          values: [],
        };
      }
      if (attempt === 0 && DNS_TRANSIENT_CODES.has(code)) {
        continue;
      }
      return {
        provider: 'Node.js resolver',
        timestamp: new Date().toISOString(),
        type,
        confidence: 'low',
        unavailable: true,
        values: [],
        error: 'Local resolver lookup failed',
      };
    }
  }
  return {
    provider: 'Node.js resolver',
    timestamp: new Date().toISOString(),
    type,
    confidence: 'low',
    unavailable: true,
    values: [],
    error: 'Local resolver lookup failed',
  };
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ hostname?: unknown; type?: unknown; includePropagation?: unknown }>(request);
    if (typeof body.hostname !== 'string' || !body.hostname.trim()) {
      return errorResponse('Invalid hostname provided', 400, 'INVALID_HOSTNAME');
    }

    if (body.type !== undefined && body.type !== '' && !isDnsType(body.type)) {
      return errorResponse(
        `Unsupported DNS record type. Supported types: ${DNS_TYPES.join(', ')}`,
        400,
        'INVALID_DNS_TYPE'
      );
    }

    const normalizedHost = normalizeHostname(body.hostname);
    const rate = await consumeRateLimit(request, normalizedHost, {
      endpoint: 'doh',
      ipLimit: 45,
      targetLimit: 15,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const hostname = await assertPublicHostname(normalizedHost);
    const types = isDnsType(body.type) ? [body.type.toUpperCase() as DnsType] : [...DEFAULT_DNS_TYPES];
    const includePropagation = body.includePropagation === true;

    const comparisons = await Promise.all(
      types.map(async (type) => {
        const [local, doh, cloudflareDoh, quad9Doh] = await Promise.all([
          queryLocal(hostname, type),
          queryDohProvider('google', 'Google Public DNS over HTTPS', 'https://dns.google/resolve', hostname, type),
          includePropagation
            ? queryDohProvider(
                'cloudflare',
                'Cloudflare DNS over HTTPS',
                'https://cloudflare-dns.com/dns-query',
                hostname,
                type
              )
            : Promise.resolve(undefined),
          includePropagation
            ? queryDohProvider(
                'quad9',
                'Quad9 DNS over HTTPS',
                'https://dns.quad9.net:5053/dns-query',
                hostname,
                type
              )
            : Promise.resolve(undefined),
        ]);
        return {
          type,
          local,
          doh,
          ...(cloudflareDoh ? { cloudflareDoh } : {}),
          ...(quad9Doh ? { quad9Doh } : {}),
        };
      })
    );

    return NextResponse.json({
      success: true,
      hostname,
      provider: includePropagation ? 'Multi-resolver DoH propagation' : 'Resolver comparison',
      timestamp: new Date().toISOString(),
      partial: comparisons.some((item) => item.local.unavailable || item.doh.unavailable),
      comparisons,
    });
  } catch (error) {
    return jsonError(error);
  }
}
