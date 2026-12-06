import { NextResponse } from 'next/server';
import net from 'net';
import {
  assertPublicHostname,
  cachedJson,
  consumeRateLimit,
  errorResponse,
  fetchWithRetry,
  jsonError,
  normalizeHostname,
  normalizeTargetUrl,
  parseJsonBody,
  PublicTargetError,
  rateLimitResponse,
  readJsonResponse,
  TIMEOUTS,
} from '@/lib/server/scanner';

interface RdapEvent {
  eventAction?: string;
  eventDate?: string;
}

interface RdapNameServer {
  ldhName?: string;
  unicodeName?: string;
}

interface RdapEntity {
  roles?: string[];
  fn?: string;
  vcardArray?: [string, unknown[]];
}

interface RdapResponse {
  objectClassName?: string;
  ldhName?: string;
  unicodeName?: string;
  handle?: string;
  name?: string;
  country?: string;
  startAddress?: string;
  endAddress?: string;
  status?: string[];
  events?: RdapEvent[];
  nameservers?: RdapNameServer[];
  entities?: RdapEntity[];
  port43?: string;
  rdapConformance?: string[];
  notices?: { title?: string; description?: string[] }[];
}

interface BootstrapResponse {
  services?: [string[], string[]][];
}

const MAX_RDAP_REDIRECTS = 3;

function getEntityName(entity: RdapEntity) {
  if (entity.fn) return entity.fn;
  const entries = entity.vcardArray?.[1];
  if (!Array.isArray(entries)) return '';

  const fn = entries.find((entry) => Array.isArray(entry) && entry[0] === 'fn') as
    | [string, unknown, unknown, string]
    | undefined;
  return typeof fn?.[3] === 'string' ? fn[3] : '';
}

function tldForDomain(domain: string) {
  const parts = domain.split('.');
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

/**
 * Fetches an RDAP JSON document while safely following HTTPS 3xx referrals
 * (required because rdap.org always answers 302 to the authoritative registry).
 */
async function fetchRdapJson(startUrl: string): Promise<RdapResponse | null> {
  let current = startUrl;
  for (let hop = 0; hop <= MAX_RDAP_REDIRECTS; hop += 1) {
    const response = await fetchWithRetry(
      current,
      { headers: { Accept: 'application/rdap+json, application/json', 'User-Agent': 'CyberKit/1.0' } },
      TIMEOUTS.dnsRdapMs
    );
    if (response.status === 404) return null;
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get('location');
      if (!location) throw new PublicTargetError('RDAP redirect missing Location header', 502, 'RDAP_REDIRECT_ERROR', true);
      const nextUrl = normalizeTargetUrl(location, new URL(current));
      if (nextUrl.protocol !== 'https:') {
        throw new PublicTargetError('RDAP redirect refused non-HTTPS target', 502, 'RDAP_INSECURE_REDIRECT');
      }
      current = nextUrl.toString();
      continue;
    }
    if (!response.ok) {
      throw new PublicTargetError(`RDAP server returned HTTP ${response.status}`, 502, 'RDAP_UPSTREAM_ERROR', response.status >= 500);
    }
    return await readJsonResponse<RdapResponse>(response);
  }
  throw new PublicTargetError('RDAP lookup exceeded maximum redirects', 502, 'RDAP_TOO_MANY_REDIRECTS');
}

async function getBootstrapRdapBase(kind: 'dns' | 'asn', key: string) {
  const bootstrapUrl = kind === 'dns' ? 'https://data.iana.org/rdap/dns.json' : 'https://data.iana.org/rdap/asn.json';
  const bootstrap = await cachedJson(`iana:rdap:${kind}-bootstrap`, 24 * 60 * 60_000, async () => {
    const response = await fetchWithRetry(
      bootstrapUrl,
      { headers: { Accept: 'application/json' } },
      TIMEOUTS.dnsRdapMs
    );
    if (!response.ok) throw new PublicTargetError(`IANA RDAP bootstrap returned HTTP ${response.status}`, 502, 'RDAP_BOOTSTRAP_ERROR', true);
    return await readJsonResponse<BootstrapResponse>(response);
  });

  if (kind === 'dns') {
    const service = bootstrap.services?.find(([tlds]) => tlds.map((item) => item.toLowerCase()).includes(key));
    return service?.[1]?.[0] || null;
  }

  const asnNum = Number(key);
  const service = bootstrap.services?.find(([ranges]) =>
    ranges.some((range) => {
      const [startStr, endStr] = range.split('-');
      const start = Number(startStr);
      const end = endStr ? Number(endStr) : start;
      return Number.isFinite(start) && Number.isFinite(end) && asnNum >= start && asnNum <= end;
    })
  );
  return service?.[1]?.[0] || null;
}

async function lookupDomainRdap(domain: string) {
  return cachedJson(`rdap:domain:${domain}`, 60 * 60_000, async () => {
    const rdapOrg = await fetchRdapJson(`https://rdap.org/domain/${encodeURIComponent(domain)}`).catch(() => null);
    if (rdapOrg) return { provider: 'RDAP.org', data: rdapOrg };

    const tld = tldForDomain(domain);
    if (!tld) {
      throw new PublicTargetError('TLD not supported: enter a fully-qualified domain name', 400, 'TLD_NOT_SUPPORTED');
    }

    const base = await getBootstrapRdapBase('dns', tld);
    if (!base) {
      throw new PublicTargetError(`TLD not supported by IANA RDAP bootstrap: .${tld}`, 400, 'TLD_NOT_SUPPORTED');
    }

    const registryUrl = new URL(`domain/${encodeURIComponent(domain)}`, base.endsWith('/') ? base : `${base}/`);
    const registryData = await fetchRdapJson(registryUrl.toString());
    if (!registryData) {
      throw new PublicTargetError('RDAP record not found for this domain', 404, 'RDAP_NOT_FOUND');
    }
    return { provider: `IANA bootstrap (${new URL(base).hostname})`, data: registryData };
  });
}

async function lookupIpRdap(ip: string) {
  return cachedJson(`rdap:ip:${ip}`, 60 * 60_000, async () => {
    const data = await fetchRdapJson(`https://rdap.org/ip/${encodeURIComponent(ip)}`);
    if (!data) {
      throw new PublicTargetError('RDAP record not found for this IP address', 404, 'RDAP_NOT_FOUND');
    }
    return { provider: 'RDAP.org (IP)', data };
  });
}

async function lookupAsnRdap(asnNumber: string) {
  return cachedJson(`rdap:asn:${asnNumber}`, 60 * 60_000, async () => {
    const rdapOrg = await fetchRdapJson(`https://rdap.org/autnum/${encodeURIComponent(asnNumber)}`).catch(() => null);
    if (rdapOrg) return { provider: 'RDAP.org (ASN)', data: rdapOrg };

    const base = await getBootstrapRdapBase('asn', asnNumber);
    if (!base) {
      throw new PublicTargetError(`ASN ${asnNumber} is not listed in IANA RDAP bootstrap`, 404, 'RDAP_NOT_FOUND');
    }
    const registryUrl = new URL(`autnum/${encodeURIComponent(asnNumber)}`, base.endsWith('/') ? base : `${base}/`);
    const registryData = await fetchRdapJson(registryUrl.toString());
    if (!registryData) {
      throw new PublicTargetError(`RDAP record not found for AS${asnNumber}`, 404, 'RDAP_NOT_FOUND');
    }
    return { provider: `IANA bootstrap (${new URL(base).hostname})`, data: registryData };
  });
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ hostname?: unknown }>(request);
    if (typeof body.hostname !== 'string' || !body.hostname.trim()) {
      return errorResponse('Invalid domain, IP, or ASN provided', 400, 'INVALID_DOMAIN');
    }

    const rawInput = body.hostname.trim();
    const asnMatch = /^AS(\d{1,10})$/i.exec(rawInput);

    if (asnMatch) {
      const asnNumber = asnMatch[1];
      const rate = await consumeRateLimit(request, `as${asnNumber}`, {
        endpoint: 'rdap',
        ipLimit: 25,
        targetLimit: 5,
        windowMs: 60_000,
        cooldownMs: 8_000,
      });
      if (rate.limited) return rateLimitResponse(rate.retryAfter);

      const { provider, data } = await lookupAsnRdap(asnNumber);
      const events = data.events || [];
      const registrar = (data.entities || []).find((entity) =>
        entity.roles?.some((role) => role === 'registrant' || role === 'administrative' || role === 'registrar')
      );
      return NextResponse.json({
        success: true,
        provider,
        timestamp: new Date().toISOString(),
        confidence: 'high',
        partial: false,
        domain: `AS${asnNumber}`,
        domainName: data.name || data.handle || `AS${asnNumber}`,
        status: data.status || [],
        registrar: registrar ? getEntityName(registrar) : '',
        events,
        nameservers: [],
        port43: data.port43 || '',
        rdapConformance: data.rdapConformance || [],
        notices: data.notices || [],
        raw: data,
      });
    }

    const normalized = normalizeHostname(rawInput);
    const rate = await consumeRateLimit(request, normalized, {
      endpoint: 'rdap',
      ipLimit: 25,
      targetLimit: 5,
      windowMs: 60_000,
      cooldownMs: 8_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const target = await assertPublicHostname(normalized);
    const { provider, data } =
      net.isIP(target) !== 0 ? await lookupIpRdap(target) : await lookupDomainRdap(target);

    const events = data.events || [];
    const nameservers = (data.nameservers || [])
      .map((ns) => ns.ldhName || ns.unicodeName)
      .filter((ns): ns is string => Boolean(ns));
    const registrar = (data.entities || []).find((entity) =>
      entity.roles?.some((role) => role === 'registrar' || role === 'registrant')
    );

    return NextResponse.json({
      success: true,
      provider,
      timestamp: new Date().toISOString(),
      confidence:
        data.objectClassName === 'domain' || data.objectClassName === 'ip network' ? 'high' : 'medium',
      partial: false,
      domain: target,
      domainName: data.ldhName || data.unicodeName || data.name || data.handle || target,
      status: data.status || [],
      registrar: registrar ? getEntityName(registrar) : '',
      events,
      nameservers,
      port43: data.port43 || '',
      rdapConformance: data.rdapConformance || [],
      notices: data.notices || [],
      raw: data,
    });
  } catch (error) {
    return jsonError(error);
  }
}
