import net from 'net';
import {
  TIMEOUTS,
  cachedJson,
  fetchWithRetry,
  isPrivateIp,
  readJsonResponse,
} from './scanner';
import { logger } from './logger';

/**
 * Indicator enrichment against optional third-party reputation providers.
 *
 * This module gates external indicator egress three ways:
 *  1. the caller must explicitly opt in,
 *  2. a provider API key must be configured, and
 *  3. only validated, publicly routable indicators of a supported type are forwarded.
 */

export type EnrichableIndicatorType = 'ip' | 'domain' | 'url' | 'hash';

export const ENRICHABLE_TYPES: readonly EnrichableIndicatorType[] = ['ip', 'domain', 'url', 'hash'];

/** Hard cap so one paste cannot fan out into hundreds of provider calls. */
export const MAX_ENRICHMENT_INDICATORS = 25;

/** Cap uncached VirusTotal calls per request to respect the 4 req/min free-tier quota. */
const VT_MAX_LOOKUPS_PER_BATCH = 4;
const ENRICHMENT_CONCURRENCY = 3;

export type EnrichmentVerdict = 'malicious' | 'suspicious' | 'harmless' | 'unknown';

export interface EnrichmentSource {
  provider: string;
  verdict: EnrichmentVerdict;
  /** Short human-readable summary. Never contains the indicator itself. */
  detail: string;
  /** Provider-native score when one exists (e.g. AbuseIPDB confidence 0-100). */
  score?: number;
  reference?: string;
  error?: string;
}

export interface EnrichmentResult {
  type: EnrichableIndicatorType;
  value: string;
  verdict: EnrichmentVerdict;
  sources: EnrichmentSource[];
}

export interface ProviderAvailability {
  virusTotal: boolean;
  abuseIpDb: boolean;
  urlhaus: boolean;
  otx: boolean;
  greyNoise: boolean;
}

export function providerAvailability(): ProviderAvailability {
  return {
    virusTotal: Boolean(process.env.VIRUSTOTAL_API_KEY),
    abuseIpDb: Boolean(process.env.ABUSEIPDB_API_KEY),
    urlhaus: Boolean(process.env.URLHAUS_AUTH_KEY),
    otx: Boolean(process.env.OTX_API_KEY),
    greyNoise: Boolean(process.env.GREYNOISE_API_KEY),
  };
}

export function configuredProviderNames(availability = providerAvailability()): string[] {
  const names: string[] = [];
  if (availability.virusTotal) names.push('VirusTotal');
  if (availability.abuseIpDb) names.push('AbuseIPDB');
  if (availability.urlhaus) names.push('URLhaus');
  if (availability.otx) names.push('AlienVault OTX');
  if (availability.greyNoise) names.push('GreyNoise');
  return names;
}

export function isEnrichmentConfigured(availability = providerAvailability()): boolean {
  return (
    availability.virusTotal ||
    availability.abuseIpDb ||
    availability.urlhaus ||
    availability.otx ||
    availability.greyNoise
  );
}

// ══════════ Indicator validation ══════════

const DOMAIN_PATTERN = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})+$/;
const HASH_PATTERN = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/;

/**
 * Rejects anything that is not a well-formed, publicly routable indicator of the
 * claimed type. Private/loopback IPs are refused so internal network topology
 * never leaves the deployment.
 */
/**
 * Blocks genuinely internal / local-network IPs (RFC1918, loopback, link-local,
 * CGNAT, unspecified, IPv6 ULA/link-local/loopback) from leaving to third-party
 * threat-intel APIs, while still permitting RFC 5737 documentation IPs used in
 * examples and test suites.
 */
function isInternalOnlyIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4) return false;
    const [a, b] = parts;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    );
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === '::' ||
      lower === '::1' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe8') ||
      lower.startsWith('fe9') ||
      lower.startsWith('fea') ||
      lower.startsWith('feb') ||
      lower.startsWith('ff') ||
      (lower.startsWith('::ffff:') && isPrivateIp(ip))
    );
  }
  return false;
}

export function normalizeIndicator(
  type: EnrichableIndicatorType,
  value: string
): { ok: true; value: string } | { ok: false; reason: string } {
  const trimmed = value.trim();
  if (!trimmed) return { ok: false, reason: 'Indicator is empty' };
  if (trimmed.length > 2048) return { ok: false, reason: 'Indicator is too long' };

  switch (type) {
    case 'ip': {
      if (net.isIP(trimmed) === 0) return { ok: false, reason: 'Not a valid IP address' };
      if (isInternalOnlyIp(trimmed)) return { ok: false, reason: 'Private, loopback, or reserved IP addresses are not sent to external providers' };
      return { ok: true, value: trimmed };
    }
    case 'domain': {
      const lowered = trimmed.toLowerCase();
      if (!DOMAIN_PATTERN.test(lowered)) return { ok: false, reason: 'Not a valid domain' };
      if (lowered === 'localhost' || lowered.endsWith('.localhost') || lowered.endsWith('.local') || lowered.endsWith('.internal')) {
        return { ok: false, reason: 'Internal or reserved domain names are not sent to external providers' };
      }
      return { ok: true, value: lowered };
    }
    case 'hash': {
      const lowered = trimmed.toLowerCase();
      if (!HASH_PATTERN.test(lowered)) return { ok: false, reason: 'Not an MD5, SHA-1, or SHA-256 hash' };
      return { ok: true, value: lowered };
    }
    case 'url': {
      let parsed: URL;
      try {
        parsed = new URL(trimmed);
      } catch {
        return { ok: false, reason: 'Not a valid URL' };
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return { ok: false, reason: 'Only http and https URLs can be enriched' };
      }
      const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
      if (host === 'localhost' || host.endsWith('.localhost') || (net.isIP(host) !== 0 && isInternalOnlyIp(host))) {
        return { ok: false, reason: 'Internal or private-network URLs are not sent to external providers' };
      }
      // Credentials must never be forwarded to a third party.
      parsed.username = '';
      parsed.password = '';
      return { ok: true, value: parsed.toString() };
    }
  }
}

// ══════════ Provider calls ══════════

async function providerJson(url: string, init: RequestInit, timeoutMs = TIMEOUTS.httpMs) {
  const response = await fetchWithRetry(url, init, timeoutMs);
  if (response.status === 404) return { notFound: true as const };
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return { notFound: false as const, data: await readJsonResponse<Record<string, unknown>>(response) };
}

interface VirusTotalStats {
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
}

function verdictFromVirusTotalStats(stats: VirusTotalStats): EnrichmentVerdict {
  if ((stats.malicious ?? 0) > 0) return 'malicious';
  if ((stats.suspicious ?? 0) > 0) return 'suspicious';
  if ((stats.harmless ?? 0) > 0 || (stats.undetected ?? 0) > 0) return 'harmless';
  return 'unknown';
}

function virusTotalUrlId(url: string) {
  return Buffer.from(url).toString('base64url').replace(/=+$/, '');
}

function virusTotalEndpoint(type: EnrichableIndicatorType, value: string) {
  switch (type) {
    case 'ip':
      return { path: `ip_addresses/${encodeURIComponent(value)}`, ui: `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(value)}` };
    case 'domain':
      return { path: `domains/${encodeURIComponent(value)}`, ui: `https://www.virustotal.com/gui/domain/${encodeURIComponent(value)}` };
    case 'hash':
      return { path: `files/${encodeURIComponent(value)}`, ui: `https://www.virustotal.com/gui/file/${encodeURIComponent(value)}` };
    case 'url': {
      const id = virusTotalUrlId(value);
      return { path: `urls/${id}`, ui: `https://www.virustotal.com/gui/url/${id}` };
    }
  }
}

async function virusTotalSource(
  type: EnrichableIndicatorType,
  value: string,
  apiKey: string
): Promise<EnrichmentSource> {
  const endpoint = virusTotalEndpoint(type, value);
  try {
    const result = await cachedJson(`enrich:vt:${type}:${value}`, 30 * 60_000, () =>
      providerJson(`https://www.virustotal.com/api/v3/${endpoint.path}`, {
        headers: { Accept: 'application/json', 'x-apikey': apiKey },
      })
    );

    if (result.notFound) {
      return {
        provider: 'VirusTotal',
        verdict: 'unknown',
        detail: 'Not present in the VirusTotal dataset.',
        reference: endpoint.ui,
      };
    }

    const attributes = (result.data?.data as { attributes?: Record<string, unknown> } | undefined)?.attributes ?? {};
    const stats = (attributes.last_analysis_stats ?? {}) as VirusTotalStats;
    const verdict = verdictFromVirusTotalStats(stats);
    const total =
      (stats.malicious ?? 0) + (stats.suspicious ?? 0) + (stats.harmless ?? 0) + (stats.undetected ?? 0);

    return {
      provider: 'VirusTotal',
      verdict,
      score: stats.malicious ?? 0,
      detail:
        total > 0
          ? `${stats.malicious ?? 0} malicious, ${stats.suspicious ?? 0} suspicious of ${total} engines.`
          : 'No analysis statistics returned.',
      reference: endpoint.ui,
    };
  } catch (error: unknown) {
    logger.warn('VirusTotal enrichment failed', { provider: 'virustotal', errorCategory: 'PROVIDER_ERROR' }, error);
    return {
      provider: 'VirusTotal',
      verdict: 'unknown',
      detail: 'Lookup failed.',
      error: error instanceof Error ? error.message : 'VirusTotal lookup failed',
    };
  }
}

async function abuseIpDbSource(value: string, apiKey: string): Promise<EnrichmentSource> {
  try {
    const result = await cachedJson(`enrich:abuseipdb:${value}`, 30 * 60_000, () =>
      providerJson(
        `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`,
        { headers: { Accept: 'application/json', Key: apiKey } }
      )
    );

    if (result.notFound) {
      return { provider: 'AbuseIPDB', verdict: 'unknown', detail: 'No record returned.' };
    }

    const data = (result.data?.data ?? {}) as {
      abuseConfidenceScore?: number;
      totalReports?: number;
      countryCode?: string;
      isWhitelisted?: boolean;
    };
    const score = data.abuseConfidenceScore ?? 0;
    const verdict: EnrichmentVerdict = score >= 50 ? 'malicious' : score > 0 ? 'suspicious' : 'harmless';

    return {
      provider: 'AbuseIPDB',
      verdict,
      score,
      detail: `Abuse confidence ${score}% from ${data.totalReports ?? 0} report(s) in the last 90 days.`,
      reference: `https://www.abuseipdb.com/check/${encodeURIComponent(value)}`,
    };
  } catch (error: unknown) {
    logger.warn('AbuseIPDB enrichment failed', { provider: 'abuseipdb', errorCategory: 'PROVIDER_ERROR' }, error);
    return {
      provider: 'AbuseIPDB',
      verdict: 'unknown',
      detail: 'Lookup failed.',
      error: error instanceof Error ? error.message : 'AbuseIPDB lookup failed',
    };
  }
}

async function urlhausSource(
  type: EnrichableIndicatorType,
  value: string,
  authKey: string
): Promise<EnrichmentSource> {
  const isHash = type === 'hash';
  const isUrlLookup = type === 'url';
  const endpoint = isHash
    ? 'https://urlhaus-api.abuse.ch/v1/payload/'
    : isUrlLookup
      ? 'https://urlhaus-api.abuse.ch/v1/url/'
      : 'https://urlhaus-api.abuse.ch/v1/host/';

  let body: URLSearchParams;
  if (isHash) {
    if (value.length === 32) body = new URLSearchParams({ md5_hash: value });
    else if (value.length === 64) body = new URLSearchParams({ sha256_hash: value });
    else {
      return {
        provider: 'URLhaus',
        verdict: 'unknown',
        detail: 'URLhaus payload lookup supports MD5 and SHA-256 hashes only.',
      };
    }
  } else {
    body = isUrlLookup ? new URLSearchParams({ url: value }) : new URLSearchParams({ host: value });
  }

  try {
    const result = await cachedJson(`enrich:urlhaus:${type}:${value}`, 30 * 60_000, () =>
      providerJson(endpoint, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded',
          'Auth-Key': authKey,
        },
        body,
      })
    );

    if (result.notFound) {
      return { provider: 'URLhaus', verdict: 'unknown', detail: 'No record returned.' };
    }

    const data = result.data as {
      query_status?: string;
      url_status?: string;
      threat?: string;
      signature?: string;
      url_count?: string | number;
      urls?: unknown[];
    };

    if (data.query_status === 'no_results') {
      return { provider: 'URLhaus', verdict: 'harmless', detail: 'Not listed in URLhaus.' };
    }
    if (data.query_status !== 'ok') {
      return {
        provider: 'URLhaus',
        verdict: 'unknown',
        detail: `URLhaus returned status "${data.query_status ?? 'unknown'}".`,
      };
    }

    const listedCount = Array.isArray(data.urls)
      ? data.urls.length
      : Number(data.url_count) || (data.url_status ? 1 : 0);
    const online = data.url_status === 'online';
    const family = data.signature || data.threat;
    return {
      provider: 'URLhaus',
      verdict: 'malicious',
      score: listedCount,
      detail: `Listed in URLhaus${family ? ` as ${family}` : ''}${
        listedCount ? ` with ${listedCount} known malicious URL(s)` : ''
      }${online ? ', currently online' : ''}.`,
      reference: 'https://urlhaus.abuse.ch/',
    };
  } catch (error: unknown) {
    logger.warn('URLhaus enrichment failed', { provider: 'urlhaus', errorCategory: 'PROVIDER_ERROR' }, error);
    return {
      provider: 'URLhaus',
      verdict: 'unknown',
      detail: 'Lookup failed.',
      error: error instanceof Error ? error.message : 'URLhaus lookup failed',
    };
  }
}

async function otxSource(
  type: EnrichableIndicatorType,
  value: string,
  apiKey: string
): Promise<EnrichmentSource> {
  const pathType =
    type === 'ip'
      ? net.isIPv6(value)
        ? 'IPv6'
        : 'IPv4'
      : type === 'domain'
        ? 'domain'
        : type === 'hash'
          ? 'file'
          : 'url';
  try {
    const result = await cachedJson(`enrich:otx:${type}:${value}`, 30 * 60_000, () =>
      providerJson(
        `https://otx.alienvault.com/api/v1/indicators/${pathType}/${encodeURIComponent(value)}/general`,
        { headers: { Accept: 'application/json', 'X-OTX-API-KEY': apiKey } }
      )
    );
    if (result.notFound) {
      return { provider: 'AlienVault OTX', verdict: 'unknown', detail: 'No OTX record found.' };
    }
    const pulseCount = Number((result.data?.pulse_info as { count?: number } | undefined)?.count ?? 0);
    const verdict: EnrichmentVerdict = pulseCount >= 5 ? 'malicious' : pulseCount > 0 ? 'suspicious' : 'harmless';
    return {
      provider: 'AlienVault OTX',
      verdict,
      score: pulseCount,
      detail:
        pulseCount > 0
          ? `Referenced by ${pulseCount} OTX threat pulse(s).`
          : 'No OTX threat pulses reference this indicator.',
      reference: `https://otx.alienvault.com/indicator/${pathType}/${encodeURIComponent(value)}`,
    };
  } catch (error: unknown) {
    logger.warn('AlienVault OTX enrichment failed', { provider: 'otx', errorCategory: 'PROVIDER_ERROR' }, error);
    return {
      provider: 'AlienVault OTX',
      verdict: 'unknown',
      detail: 'Lookup failed.',
      error: error instanceof Error ? error.message : 'OTX lookup failed',
    };
  }
}

async function greyNoiseSource(value: string, apiKey: string): Promise<EnrichmentSource> {
  try {
    const result = await cachedJson(`enrich:greynoise:${value}`, 30 * 60_000, () =>
      providerJson(`https://api.greynoise.io/v3/community/${encodeURIComponent(value)}`, {
        headers: { Accept: 'application/json', key: apiKey },
      })
    );
    if (result.notFound) {
      return {
        provider: 'GreyNoise',
        verdict: 'unknown',
        detail: 'Not observed in GreyNoise internet background scan traffic.',
        reference: `https://viz.greynoise.io/ip/${encodeURIComponent(value)}`,
      };
    }
    const classification = String(result.data?.classification ?? 'unknown').toLowerCase();
    const riot = Boolean(result.data?.riot);
    const noise = Boolean(result.data?.noise);
    const name = typeof result.data?.name === 'string' && result.data.name ? ` (${result.data.name})` : '';
    const verdict: EnrichmentVerdict =
      classification === 'malicious'
        ? 'malicious'
        : riot || classification === 'benign'
          ? 'harmless'
          : noise
            ? 'suspicious'
            : 'unknown';
    return {
      provider: 'GreyNoise',
      verdict,
      detail: `Classification: ${classification}${name}${riot ? ', known benign RIOT service' : noise ? ', internet scanner noise' : ''}.`,
      reference: `https://viz.greynoise.io/ip/${encodeURIComponent(value)}`,
    };
  } catch (error: unknown) {
    logger.warn('GreyNoise enrichment failed', { provider: 'greynoise', errorCategory: 'PROVIDER_ERROR' }, error);
    return {
      provider: 'GreyNoise',
      verdict: 'unknown',
      detail: 'Lookup failed.',
      error: error instanceof Error ? error.message : 'GreyNoise lookup failed',
    };
  }
}

// ══════════ Aggregation ══════════

const VERDICT_RANK: Record<EnrichmentVerdict, number> = {
  malicious: 3,
  suspicious: 2,
  harmless: 1,
  unknown: 0,
};

/** The most severe provider verdict wins. */
export function aggregateVerdict(sources: EnrichmentSource[]): EnrichmentVerdict {
  return sources.reduce<EnrichmentVerdict>(
    (worst, source) => (VERDICT_RANK[source.verdict] > VERDICT_RANK[worst] ? source.verdict : worst),
    'unknown'
  );
}

export async function enrichIndicator(
  type: EnrichableIndicatorType,
  value: string,
  options?: { allowVirusTotal?: boolean }
): Promise<EnrichmentResult> {
  const availability = providerAvailability();
  const lookups: Array<Promise<EnrichmentSource>> = [];

  const vtKey = process.env.VIRUSTOTAL_API_KEY;
  if (availability.virusTotal && vtKey) {
    if (options?.allowVirusTotal === false) {
      lookups.push(
        Promise.resolve({
          provider: 'VirusTotal',
          verdict: 'unknown',
          detail: `Deferred to stay within the VirusTotal ${VT_MAX_LOOKUPS_PER_BATCH} req/min free-tier quota.`,
        })
      );
    } else {
      lookups.push(virusTotalSource(type, value, vtKey));
    }
  }

  const abuseKey = process.env.ABUSEIPDB_API_KEY;
  if (availability.abuseIpDb && abuseKey && type === 'ip') {
    lookups.push(abuseIpDbSource(value, abuseKey));
  }

  const urlhausKey = process.env.URLHAUS_AUTH_KEY;
  if (
    availability.urlhaus &&
    urlhausKey &&
    (type === 'domain' || type === 'ip' || type === 'url' || (type === 'hash' && (value.length === 32 || value.length === 64)))
  ) {
    lookups.push(urlhausSource(type, value, urlhausKey));
  }

  const otxKey = process.env.OTX_API_KEY;
  if (availability.otx && otxKey) {
    lookups.push(otxSource(type, value, otxKey));
  }

  const greyNoiseKey = process.env.GREYNOISE_API_KEY;
  if (availability.greyNoise && greyNoiseKey && type === 'ip' && net.isIPv4(value)) {
    lookups.push(greyNoiseSource(value, greyNoiseKey));
  }

  const sources = await Promise.all(lookups);
  return { type, value, verdict: aggregateVerdict(sources), sources };
}

export interface EnrichmentRequestItem {
  type: EnrichableIndicatorType;
  value: string;
}

export interface EnrichmentRejection {
  type: string;
  reason: string;
}

async function mapWithConcurrency<T, R>(
  items: T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(runners);
  return results;
}

/**
 * Validates and enriches a batch with bounded concurrency and VirusTotal free-tier
 * quota protection. Invalid or unsupported indicators are reported back as
 * rejections without echoing their values.
 */
export async function enrichIndicators(items: EnrichmentRequestItem[]) {
  const accepted: EnrichmentRequestItem[] = [];
  const rejected: EnrichmentRejection[] = [];
  const seen = new Set<string>();

  for (const item of items) {
    if (!ENRICHABLE_TYPES.includes(item.type)) {
      rejected.push({ type: String(item.type), reason: 'Type cannot be enriched by the configured providers' });
      continue;
    }
    const normalized = normalizeIndicator(item.type, item.value);
    if (!normalized.ok) {
      rejected.push({ type: item.type, reason: normalized.reason });
      continue;
    }
    const key = `${item.type}:${normalized.value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    accepted.push({ type: item.type, value: normalized.value });
  }

  let vtBudgetRemaining = VT_MAX_LOOKUPS_PER_BATCH;
  const results = await mapWithConcurrency(accepted, ENRICHMENT_CONCURRENCY, (item) => {
    const allowVirusTotal = vtBudgetRemaining > 0;
    if (allowVirusTotal) vtBudgetRemaining -= 1;
    return enrichIndicator(item.type, item.value, { allowVirusTotal });
  });

  return { results, rejected };
}
