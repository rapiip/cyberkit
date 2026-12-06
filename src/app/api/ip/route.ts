import { NextResponse } from 'next/server';
import net from 'net';
import {
  cachedJson,
  consumeRateLimit,
  errorResponse,
  envHeader,
  fetchWithRetry,
  jsonError,
  normalizeHostname,
  parseJsonBody,
  rateLimitResponse,
  readJsonResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';
import { logger } from '@/lib/server/logger';

interface GeolocationResponse {
  success?: boolean;
  message?: string;
  ip?: string;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  postal?: string;
  latitude?: number;
  longitude?: number;
  timezone?: { id?: string };
  connection?: {
    asn?: number;
    org?: string;
    isp?: string;
    domain?: string;
  };
}

interface ShodanInternetDbResponse {
  ip?: string;
  ports?: number[];
  cpes?: string[];
  hostnames?: string[];
  tags?: string[];
  vulns?: string[];
}

interface RipePrefixOverviewResponse {
  data?: {
    resource?: string;
    asns?: Array<{ asn?: number; holder?: string }>;
  };
}

interface RipeRpkiResponse {
  data?: {
    status?: string;
  };
}

async function optionalJson<T = Record<string, unknown>>(
  url: string,
  init: RequestInit,
  timeoutMs = TIMEOUTS.httpMs
): Promise<T> {
  const response = await fetchWithRetry(url, init, timeoutMs);
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return readJsonResponse<T>(response);
}

/**
 * Free, zero-key Shodan InternetDB lookup for open ports, CPEs, tags, and CVEs.
 */
async function getShodanInternetDb(ip: string) {
  if (net.isIPv4(ip) === false) return null;
  return cachedJson(`free:internetdb:${ip}`, 30 * 60_000, async () => {
    const response = await fetchWithRetry(
      `https://internetdb.shodan.io/${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } },
      TIMEOUTS.httpMs,
      1
    );
    if (response.status === 404) {
      return { ip, ports: [], cpes: [], hostnames: [], tags: [], vulns: [] };
    }
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await readJsonResponse<ShodanInternetDbResponse>(response);
    return {
      ip: data.ip ?? ip,
      ports: Array.isArray(data.ports) ? data.ports.slice(0, 50) : [],
      cpes: Array.isArray(data.cpes) ? data.cpes.slice(0, 30) : [],
      hostnames: Array.isArray(data.hostnames) ? data.hostnames.slice(0, 20) : [],
      tags: Array.isArray(data.tags) ? data.tags.slice(0, 20) : [],
      vulns: Array.isArray(data.vulns) ? data.vulns.slice(0, 50) : [],
    };
  }).catch(() => null);
}

/**
 * Free, zero-key RIPEstat BGP prefix + RPKI ROA validity lookup.
 */
async function getRipeBgpContext(ip: string) {
  return cachedJson(`free:ripestat:${ip}`, 60 * 60_000, async () => {
    const overview = await optionalJson<RipePrefixOverviewResponse>(
      `https://stat.ripe.net/data/prefix-overview/data.json?resource=${encodeURIComponent(ip)}`,
      { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } }
    );
    const prefix = overview.data?.resource ?? null;
    const primaryAsn = overview.data?.asns?.[0];
    let rpkiStatus: string | null = null;
    if (prefix && primaryAsn?.asn) {
      const rpki = await optionalJson<RipeRpkiResponse>(
        `https://stat.ripe.net/data/rpki-validation/data.json?resource=${encodeURIComponent(String(primaryAsn.asn))}&prefix=${encodeURIComponent(prefix)}`,
        { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } }
      ).catch(() => null);
      rpkiStatus = rpki?.data?.status ?? null;
    }
    return {
      provider: 'RIPEstat',
      prefix,
      asn: primaryAsn?.asn ? `AS${primaryAsn.asn}` : null,
      holder: primaryAsn?.holder ?? null,
      rpkiStatus,
    };
  }).catch(() => null);
}

async function getThreatIntel(ip: string, hostname: string) {
  const providers: Record<string, unknown> = {};
  const configuredProviders: string[] = [];
  const tasks: Array<Promise<void>> = [];

  const abuseKey = process.env.ABUSEIPDB_API_KEY;
  if (abuseKey) {
    configuredProviders.push('AbuseIPDB');
    tasks.push(
      cachedJson(`ip:abuseipdb:${ip}`, 30 * 60_000, () =>
        optionalJson(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
          { headers: { Accept: 'application/json', Key: abuseKey } }
        )
      )
        .then((data) => {
          providers.abuseIpDb = data;
        })
        .catch(() => {
          logger.warn('AbuseIPDB lookup failed', { provider: 'abuseipdb', errorCategory: 'PROVIDER_ERROR' });
          providers.abuseIpDb = { error: 'AbuseIPDB lookup failed' };
        })
    );
  }

  const shodanKey = process.env.SHODAN_API_KEY;
  if (shodanKey) {
    configuredProviders.push('Shodan');
    tasks.push(
      cachedJson(`ip:shodan:${ip}`, 30 * 60_000, () =>
        // Shodan's REST API requires authentication via the `key` query parameter,
        // not a custom request header.
        optionalJson(
          `https://api.shodan.io/shodan/host/${encodeURIComponent(ip)}?key=${encodeURIComponent(shodanKey)}`,
          { headers: { Accept: 'application/json' } }
        )
      )
        .then((data) => {
          providers.shodan = data;
        })
        .catch(() => {
          logger.warn('Shodan lookup failed', { provider: 'shodan', errorCategory: 'PROVIDER_ERROR' });
          providers.shodan = { error: 'Shodan lookup failed' };
        })
    );
  }

  const vtKey = process.env.VIRUSTOTAL_API_KEY;
  if (vtKey) {
    configuredProviders.push('VirusTotal');
    const vtType = net.isIP(hostname) ? 'ip_addresses' : 'domains';
    const vtId = vtType === 'ip_addresses' ? ip : hostname;
    tasks.push(
      cachedJson(`ip:vt:${vtType}:${vtId}`, 30 * 60_000, () =>
        optionalJson(
          `https://www.virustotal.com/api/v3/${vtType}/${encodeURIComponent(vtId)}`,
          { headers: { Accept: 'application/json', ...envHeader('VIRUSTOTAL_API_KEY', 'x-apikey') } }
        )
      )
        .then((data) => {
          providers.virusTotal = data;
        })
        .catch(() => {
          logger.warn('VirusTotal lookup failed', { provider: 'virustotal', errorCategory: 'PROVIDER_ERROR' });
          providers.virusTotal = { error: 'VirusTotal lookup failed' };
        })
    );
  }

  const urlhausKey = process.env.URLHAUS_AUTH_KEY;
  if (urlhausKey) {
    const hostTarget = net.isIP(hostname) ? ip : hostname;
    configuredProviders.push('URLhaus');
    tasks.push(
      cachedJson(`ip:urlhaus:${hostTarget}`, 30 * 60_000, () =>
        optionalJson('https://urlhaus-api.abuse.ch/v1/host/', {
          method: 'POST',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/x-www-form-urlencoded',
            'Auth-Key': urlhausKey,
          },
          body: new URLSearchParams({ host: hostTarget }),
        })
      )
        .then((data) => {
          providers.urlhaus = data;
        })
        .catch(() => {
          logger.warn('URLhaus lookup failed', { provider: 'urlhaus', errorCategory: 'PROVIDER_ERROR' });
          providers.urlhaus = { error: 'URLhaus lookup failed' };
        })
    );
  }

  await Promise.all(tasks);
  return { configuredProviders, providers };
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ ipOrDomain?: unknown; includeThreatIntel?: unknown }>(request);
    if (typeof body.ipOrDomain !== 'string' || !body.ipOrDomain.trim()) {
      return errorResponse('Invalid IP or Domain provided', 400, 'INVALID_IP_OR_DOMAIN');
    }

    const query = normalizeHostname(body.ipOrDomain);
    const rate = await consumeRateLimit(request, query, {
      endpoint: 'ip',
      ipLimit: 35,
      targetLimit: 10,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const resolvedAddresses = await resolveAndBlockPrivateIp(query);
    const resolvedIp = resolvedAddresses[0];

    const data = await cachedJson(`geo:ipwhois:${resolvedIp}`, 10 * 60_000, async () => {
      const response = await fetchWithRetry(
        `https://ipwho.is/${encodeURIComponent(resolvedIp)}`,
        { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } },
        TIMEOUTS.httpMs
      );
      return await readJsonResponse<GeolocationResponse>(response);
    });

    if (!data.success) {
      return NextResponse.json(
        {
          success: false,
          errorCode: 'GEOLOCATION_LOOKUP_FAILED',
          message: data.message || 'Failed to retrieve geolocation data',
          details: data.message,
          retryable: true,
          error: data.message || 'Failed to retrieve geolocation data',
        },
        { status: 502 }
      );
    }

    const includeThreatIntel = body.includeThreatIntel !== false;
    const [threatIntel, internetDb, bgp] = await Promise.all([
      includeThreatIntel
        ? getThreatIntel(resolvedIp, query)
        : Promise.resolve({ configuredProviders: [] as string[], providers: {} as Record<string, unknown> }),
      getShodanInternetDb(resolvedIp),
      getRipeBgpContext(resolvedIp),
    ]);

    return NextResponse.json({
      success: true,
      provider: 'ipwho.is',
      timestamp: new Date().toISOString(),
      confidence: 'medium',
      input: query,
      ip: resolvedIp,
      country: data.country,
      countryCode: data.country_code,
      region: data.region,
      city: data.city,
      zip: data.postal,
      latitude: data.latitude,
      longitude: data.longitude,
      timezone: data.timezone?.id,
      isp: data.connection?.isp,
      organization: data.connection?.org,
      asn: data.connection?.asn ? `AS${data.connection.asn}` : bgp?.asn ?? undefined,
      precisionDisclaimer: 'IP geolocation is approximate and must not be treated as a precise physical location.',
      internetDb,
      bgp,
      threatIntel,
    });
  } catch (error) {
    return jsonError(error);
  }
}
