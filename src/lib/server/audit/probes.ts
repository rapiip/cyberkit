import dns from 'dns';
import net from 'net';
import tls from 'tls';
import {
  assertAllowedOutboundPort,
  fetchPublicHttpWithRedirects,
  getHeaderValues,
  OUTBOUND_LIMITS,
  readTextResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';
import {
  certificateKeyType,
  certificateSignatureAlgorithm,
  isWeakCipherSuite,
  KEY_MINIMUM_BITS,
  type CertificateKeyType,
} from '@/lib/server/tls-parse';

const dnsPromises = dns.promises;
const PUBLIC_DNS_SERVERS = ['1.1.1.1', '8.8.8.8', '9.9.9.9'];
let fallbackDnsResolver: dns.promises.Resolver | undefined;

function getFallbackDnsResolver() {
  if (!fallbackDnsResolver) {
    fallbackDnsResolver = new dns.promises.Resolver({ timeout: TIMEOUTS.dnsRdapMs, tries: 2 });
    fallbackDnsResolver.setServers(PUBLIC_DNS_SERVERS);
  }
  return fallbackDnsResolver;
}

export type DnsLookupState = 'found' | 'empty' | 'failed';

interface DnsLookup<T> {
  state: DnsLookupState;
  values: T[];
  error?: string;
}

class DnsTimeoutError extends Error {
  constructor(label: string) {
    super(`${label} lookup exceeded ${TIMEOUTS.dnsRdapMs} ms`);
    this.name = 'DnsTimeoutError';
  }
}

const DNS_EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME', 'NXDOMAIN', 'NOTFOUND']);
const DNS_TRANSIENT_CODES = new Set(['ETIMEOUT', 'ESERVFAIL', 'EREFUSED', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET']);

function dnsErrorCode(error: unknown) {
  const code = (error as { code?: unknown } | null | undefined)?.code;
  return typeof code === 'string' ? code.toUpperCase() : '';
}

async function runDnsOperation<T>(label: string, operation: () => Promise<T[]>): Promise<T[]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new DnsTimeoutError(label)), TIMEOUTS.dnsRdapMs);
      timer.unref?.();
    });
    const result = await Promise.race([operation(), timeout]);
    return Array.isArray(result) ? result : [];
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function resolveDnsRecords<T>(
  label: string,
  operation: () => Promise<T[]>,
  fallbackOperation?: () => Promise<T[]>
): Promise<DnsLookup<T>> {
  try {
    const values = await runDnsOperation(label, operation);
    return { state: values.length > 0 ? 'found' : 'empty', values };
  } catch (error) {
    const errorCode = dnsErrorCode(error);
    if (DNS_EMPTY_CODES.has(errorCode)) return { state: 'empty', values: [] };

    const transient = DNS_TRANSIENT_CODES.has(errorCode) || error instanceof DnsTimeoutError;
    if (transient && fallbackOperation) {
      try {
        const values = await runDnsOperation(`${label} public DNS fallback`, fallbackOperation);
        return { state: values.length > 0 ? 'found' : 'empty', values };
      } catch (fallbackError) {
        if (DNS_EMPTY_CODES.has(dnsErrorCode(fallbackError))) return { state: 'empty', values: [] };
        return {
          state: 'failed',
          values: [],
          error: `DNS ${label} lookup failed`,
        };
      }
    }

    return {
      state: 'failed',
      values: [],
      error: `DNS ${label} lookup failed`,
    };
  }
}

export interface DnsPosture {
  spf: string[];
  dmarc: string | null;
  mx: string[];
  caa: Array<{ issue: string | null; issuewild: string | null }>;
  dnssec: 'not-verifiable-by-authoritative-resolver';
  lookups: { txt: DnsLookupState; mx: DnsLookupState; caa: DnsLookupState; dmarc: DnsLookupState };
  incomplete: boolean;
}

export interface DnsCheckResult {
  success: boolean;
  addresses: string[];
  lookupFailed: boolean;
  lookupStates: { a: DnsLookupState; aaaa: DnsLookupState };
  posture: DnsPosture | null;
  errors: string[];
}

export async function checkDns(hostname: string, deep = false): Promise<DnsCheckResult> {
  const bareHost = hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(bareHost) !== 0) {
    return {
      success: true,
      addresses: [bareHost],
      lookupFailed: false,
      lookupStates: { a: net.isIPv4(bareHost) ? 'found' : 'empty', aaaa: net.isIPv6(bareHost) ? 'found' : 'empty' },
      posture: null,
      errors: [],
    };
  }

  const [a, aaaa] = await Promise.all([
    resolveDnsRecords('A', () => dnsPromises.resolve4(bareHost), () => getFallbackDnsResolver().resolve4(bareHost)),
    resolveDnsRecords('AAAA', () => dnsPromises.resolve6(bareHost), () => getFallbackDnsResolver().resolve6(bareHost)),
  ]);
  const addresses = [...a.values, ...aaaa.values];
  const lookupFailed = a.state === 'failed' && aaaa.state === 'failed';
  const lookupStates = { a: a.state, aaaa: aaaa.state };
  const errors = [a.error, aaaa.error].filter((value): value is string => Boolean(value));

  if (!deep) {
    return { success: addresses.length > 0, addresses, lookupFailed, lookupStates, posture: null, errors };
  }

  const [txt, mx, caa, dmarc] = await Promise.all([
    resolveDnsRecords('TXT', () => dnsPromises.resolveTxt(bareHost), () => getFallbackDnsResolver().resolveTxt(bareHost)),
    resolveDnsRecords('MX', () => dnsPromises.resolveMx(bareHost), () => getFallbackDnsResolver().resolveMx(bareHost)),
    resolveDnsRecords('CAA', () => dnsPromises.resolveCaa(bareHost), () => getFallbackDnsResolver().resolveCaa(bareHost)),
    resolveDnsRecords(
      'DMARC TXT',
      () => dnsPromises.resolveTxt(`_dmarc.${bareHost}`),
      () => getFallbackDnsResolver().resolveTxt(`_dmarc.${bareHost}`)
    ),
  ]);
  const flattenTxt = (entry: string | string[]) => (Array.isArray(entry) ? entry.join('') : String(entry));
  const txtValues = txt.values.map(flattenTxt);
  const dmarcValues = dmarc.values.map(flattenTxt);
  const posture: DnsPosture = {
    spf: txtValues.filter((value) => /^v=spf1\b/i.test(value)),
    dmarc: dmarcValues.find((value) => /^v=dmarc1\b/i.test(value)) ?? null,
    mx: mx.values.map((entry) => entry.exchange).filter((exchange) => exchange.length > 0),
    caa: caa.values.map((entry) => ({
      issue: entry.issue ?? null,
      issuewild: entry.issuewild ?? null,
    })),
    dnssec: 'not-verifiable-by-authoritative-resolver',
    lookups: { txt: txt.state, mx: mx.state, caa: caa.state, dmarc: dmarc.state },
    incomplete: [txt, mx, caa, dmarc].some((lookup) => lookup.state === 'failed'),
  };

  return { success: addresses.length > 0, addresses, lookupFailed, lookupStates, posture, errors };
}

function certField(value: string | string[] | undefined) {
  if (Array.isArray(value)) return value.join(', ');
  return value;
}

function hostnameCoverage(hostname: string, cert: tls.PeerCertificate) {
  try {
    const failure = tls.checkServerIdentity(hostname, cert);
    return { covered: failure ? false : true, error: failure ? failure.message : null } as {
      covered: boolean | null;
      error: string | null;
    };
  } catch (error) {
    return {
      covered: null,
      error: error instanceof Error ? error.message : 'Certificate identity could not be evaluated',
    };
  }
}

type OcspStapleStatus = 'stapled' | 'not-stapled' | 'unavailable';

function ocspResponderUrls(cert: tls.PeerCertificate) {
  const entries = cert.infoAccess?.OCSP;
  const values = Array.isArray(entries) ? entries : entries ? [String(entries)] : [];
  return [...new Set(values.map((entry) => entry.trim()).filter((entry) => /^https?:\/\//i.test(entry)))].slice(0, 5);
}

function ocspStapleStatus(requested: boolean, observed: boolean, handshakeCompleted: boolean): OcspStapleStatus {
  if (observed) return 'stapled';
  if (!requested || !handshakeCompleted) return 'unavailable';
  return 'not-stapled';
}

function isoDate(value: string | undefined) {
  if (!value) return '';
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? '' : parsed.toISOString();
}

export interface TlsDetails {
  keyType: CertificateKeyType;
  bits: number | null;
  minimumKeyBits: number | null;
  signatureAlgorithm: string | null;
  subjectAltNames: string[];
  hostnameCovered: boolean | null;
  hostnameError: string | null;
  ocspStapled: boolean;
  ocspStatus: OcspStapleStatus;
  ocspUrls: string[];
  isSelfSigned: boolean;
  daysRemaining: number | null;
  weakProtocol: boolean;
  weakCipher: boolean;
  weakKey: boolean;
}

export interface TlsProbe {
  success: boolean;
  handshakeCompleted?: boolean;
  error?: string;
  protocol?: string;
  cipher?: { name?: string; version?: string; standardName?: string };
  validTo?: string;
  validFrom?: string;
  issuer?: string;
  subject?: string;
  authorized?: boolean;
  authorizationError?: string | null;
  certificateChain?: string[];
  details?: TlsDetails;
  observedPort?: number;
}

export async function checkTls(hostname: string, isHttps: boolean, targetPort: number): Promise<TlsProbe> {
  if (!isHttps) return { success: false, handshakeCompleted: false, error: 'Not using HTTPS' };
  const bareHost = hostname.replace(/^\[|\]$/g, '');
  const port = assertAllowedOutboundPort(targetPort);
  const [address] = await resolveAndBlockPrivateIp(bareHost);
  return new Promise<TlsProbe>((resolve) => {
    let settled = false;
    let ocspObserved = false;
    const finish = (result: TlsProbe) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    const connectOptions = {
      host: address,
      port,
      ...(net.isIP(bareHost) === 0 ? { servername: bareHost } : {}),
      rejectUnauthorized: false,
      requestOCSP: true,
    } as tls.ConnectionOptions;
    const socket = tls.connect(connectOptions, () => {
      try {
        const cert = socket.getPeerCertificate(true);
        const cipher = socket.getCipher();
        const protocol = socket.getProtocol();
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;
        if (!cert || Object.keys(cert).length === 0) {
          socket.destroy();
          finish({ success: false, handshakeCompleted: false, error: 'No certificate returned' });
          return;
        }
        const chain: string[] = [];
        let current: tls.DetailedPeerCertificate | undefined = cert;
        let depth = 0;
        while (current && Object.keys(current).length && depth < 6) {
          chain.push(certField(current.subject?.CN) || certField(current.subject?.O) || `certificate-${depth + 1}`);
          if (!current.issuerCertificate || current.issuerCertificate === current) break;
          current = current.issuerCertificate;
          depth += 1;
        }

        const sanNames = String(cert.subjectaltname || '')
          .split(',')
          .map((entry) => entry.trim().replace(/^(?:DNS|IP Address|IP|URI|email):/i, '').trim())
          .filter(Boolean);
        const coverage = hostnameCoverage(bareHost, cert);
        const keyType = certificateKeyType(cert);
        const minimumKeyBits = KEY_MINIMUM_BITS[keyType];
        const bits = typeof cert.bits === 'number' ? cert.bits : null;
        const signatureAlgorithm = certificateSignatureAlgorithm(cert);
        const validTo = isoDate(cert.valid_to);
        const daysRemaining = validTo
          ? Math.ceil((new Date(validTo).getTime() - Date.now()) / 86_400_000)
          : null;
        const cipherName = String(cipher?.name || cipher?.standardName || '');
        const ocspStatus = ocspStapleStatus(true, ocspObserved, true);

        socket.destroy();
        finish({
          success: Boolean(authorized && protocol),
          handshakeCompleted: true,
          protocol: protocol || '',
          cipher,
          validTo,
          validFrom: isoDate(cert.valid_from),
          issuer: certField(cert.issuer?.O) || certField(cert.issuer?.CN) || 'Unknown issuer',
          subject: certField(cert.subject?.CN) || certField(cert.subject?.O) || bareHost,
          authorized,
          authorizationError,
          certificateChain: chain,
          observedPort: port,
          details: {
            keyType,
            bits,
            minimumKeyBits,
            signatureAlgorithm,
            subjectAltNames: sanNames.slice(0, 20),
            hostnameCovered: coverage.covered,
            hostnameError: coverage.error,
            ocspStapled: ocspStatus === 'stapled',
            ocspStatus,
            ocspUrls: ocspResponderUrls(cert),
            isSelfSigned: JSON.stringify(cert.issuer) === JSON.stringify(cert.subject),
            daysRemaining,
            weakProtocol: Boolean(protocol) && !/^TLSv1\.[23]$/.test(protocol || ''),
            weakCipher: isWeakCipherSuite(cipherName),
            weakKey: bits !== null && minimumKeyBits !== null && bits < minimumKeyBits,
          },
        });
      } catch {
        socket.destroy();
        finish({ success: false, handshakeCompleted: false, error: 'Certificate could not be parsed' });
      }
    });
    socket.on('OCSPResponse', (response: Buffer) => {
      if (response && response.length > 0) ocspObserved = true;
    });
    socket.setTimeout(TIMEOUTS.tlsMs);
    socket.on('timeout', () => {
      socket.destroy();
      finish({ success: false, handshakeCompleted: false, error: 'TLS connection timeout' });
    });
    socket.on('error', () => {
      socket.destroy();
      finish({ success: false, handshakeCompleted: false, error: 'TLS handshake failed' });
    });
  });
}

const FORBIDDEN_HEADER_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export async function fetchWebSnapshot(targetUrl: URL) {
  try {
    const { response, redirectChain, finalUrl } = await fetchPublicHttpWithRedirects(
      targetUrl,
      {
        method: 'GET',
        headers: {
          'User-Agent': 'CyberKitSecurityAuditAnalyzer/1.0',
          Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      },
      TIMEOUTS.httpMs,
      OUTBOUND_LIMITS.maxRedirects
    );
    const headers: Record<string, string> = {};
    response.headers.forEach((value, key) => {
      const lower = key.toLowerCase();
      if (!FORBIDDEN_HEADER_KEYS.has(lower)) {
        headers[lower] = value;
      }
    });
    const contentType = response.headers.get('content-type');
    const body =
      contentType && /text\/html|application\/xhtml\+xml/i.test(contentType)
        ? await readTextResponse(response, {
            allowedContentTypes: [/text\/html/i, /application\/xhtml\+xml/i],
            limitBytes: 200 * 1024,
          }).catch(() => '')
        : '';
    return {
      success: true,
      status: response.status,
      headers,
      body,
      finalUrl: finalUrl.toString(),
      redirectChain,
      setCookies: getHeaderValues(response.headers, 'set-cookie'),
    };
  } catch {
    return {
      success: false,
      error: 'HTTP fetch failed',
      status: 0,
      headers: {} as Record<string, string>,
      body: '',
      finalUrl: targetUrl.toString(),
      redirectChain: [] as Array<{ url: string; status: number; location?: string }>,
      setCookies: [] as string[],
    };
  }
}

export async function checkCorsPolicy(targetUrl: URL) {
  const origins = ['https://evil.example.com', 'null'] as const;
  const probes = await Promise.allSettled(
    origins.map(async (origin) => {
      const probeWith = async (method: 'OPTIONS' | 'GET') => {
        const { response } = await fetchPublicHttpWithRedirects(
          targetUrl,
          {
            method,
            headers:
              method === 'OPTIONS'
                ? {
                    Origin: origin,
                    'Access-Control-Request-Method': 'GET',
                    'Access-Control-Request-Headers': 'content-type',
                    'User-Agent': 'CyberKitAudit/1.0',
                  }
                : {
                    Origin: origin,
                    'User-Agent': 'CyberKitAudit/1.0',
                  },
          },
          TIMEOUTS.httpMs
        );
        return {
          origin,
          status: response.status,
          allowOrigin: response.headers.get('access-control-allow-origin'),
          allowCredentials: response.headers.get('access-control-allow-credentials') === 'true',
          vary: response.headers.get('vary'),
        };
      };

      try {
        const preflight = await probeWith('OPTIONS');
        if (preflight.allowOrigin || (preflight.status !== 405 && preflight.status !== 501)) {
          return preflight;
        }
        return await probeWith('GET');
      } catch {
        return await probeWith('GET');
      }
    })
  );
  return probes.map((result, index) =>
    result.status === 'fulfilled'
      ? result.value
      : {
          origin: origins[index],
          status: 0,
          allowOrigin: null,
          allowCredentials: false,
          vary: null,
        }
  );
}

export async function checkSupportFiles(targetUrl: URL, deep = false) {
  const origin = `${targetUrl.protocol}//${targetUrl.host}`;
  const checks = [
    { key: 'robots', url: new URL('/robots.txt', origin), allowedContentTypes: [/text\/plain/i, /text\//i] },
    {
      key: 'security',
      url: new URL('/.well-known/security.txt', origin),
      fallbackUrl: new URL('/security.txt', origin),
      allowedContentTypes: [/text\/plain/i, /text\//i],
    },
    ...(deep
      ? [
          {
            key: 'sitemap',
            url: new URL('/sitemap.xml', origin),
            allowedContentTypes: [/application\/xml/i, /text\/xml/i, /text\/plain/i, /text\//i],
          },
          {
            key: 'changePassword',
            url: new URL('/.well-known/change-password', origin),
            allowedContentTypes: [/text\/plain/i, /text\//i],
          },
        ]
      : []),
  ];

  const fetchOne = async (url: URL, allowedContentTypes: RegExp[]) => {
    const { response } = await fetchPublicHttpWithRedirects(
      url,
      { headers: { 'User-Agent': 'CyberKitAudit/1.0', Accept: 'text/plain,application/xml,*/*;q=0.1' } },
      TIMEOUTS.httpMs
    );
    const text = response.ok
      ? await readTextResponse(response, { allowedContentTypes, limitBytes: 64 * 1024 }).catch(() => '')
      : '';
    return { status: response.status, text };
  };

  const settled = await Promise.allSettled(
    checks.map(async (item) => {
      const primary = await fetchOne(item.url, item.allowedContentTypes);
      if (primary.status === 200 || !('fallbackUrl' in item) || !item.fallbackUrl) {
        return { key: item.key, ...primary };
      }
      const fallback = await fetchOne(item.fallbackUrl, item.allowedContentTypes).catch(() => null);
      if (fallback && fallback.status === 200) {
        return { key: item.key, ...fallback };
      }
      return { key: item.key, ...primary };
    })
  );

  const map = Object.fromEntries(
    settled.map((result, index) => {
      const fallback = { key: checks[index].key, status: 0, text: '' };
      return [checks[index].key, result.status === 'fulfilled' ? result.value : fallback];
    })
  ) as Record<'robots' | 'security' | 'sitemap' | 'changePassword', { key: string; status: number; text: string }>;
  return map;
}

export async function checkStandardsFiles(targetUrl: URL) {
  const origin = `${targetUrl.protocol}//${targetUrl.host}`;
  const checks = [
    { key: 'manifest', url: new URL('/manifest.webmanifest', origin) },
    { key: 'adsTxt', url: new URL('/ads.txt', origin) },
    { key: 'assetlinks', url: new URL('/.well-known/assetlinks.json', origin) },
    { key: 'appleAppSiteAssociation', url: new URL('/.well-known/apple-app-site-association', origin) },
  ] as const;

  const settled = await Promise.allSettled(
    checks.map(async (item) => {
      const { response } = await fetchPublicHttpWithRedirects(
        item.url,
        { headers: { 'User-Agent': 'CyberKitAudit/1.0', Accept: 'application/json,text/plain,*/*;q=0.1' } },
        TIMEOUTS.httpMs
      );
      const text = response.ok
        ? await readTextResponse(response, {
            allowedContentTypes: [/text\//i, /application\/json/i, /application\/manifest\+json/i],
            limitBytes: 48 * 1024,
          })
        : '';
      return { key: item.key, url: item.url.toString(), status: response.status, text };
    })
  );

  return checks.map((item, index) => {
    const result = settled[index];
    if (result.status === 'fulfilled') return result.value;
    return { key: item.key, url: item.url.toString(), status: 0, text: '' };
  });
}

export function summarizeStandardsFiles(entries: Awaited<ReturnType<typeof checkStandardsFiles>>) {
  const jsonKeys = new Set(['manifest', 'assetlinks', 'appleAppSiteAssociation']);
  return entries.map((entry) => {
    let valid: boolean | null = null;
    if (entry.status === 200 && jsonKeys.has(entry.key)) {
      try {
        const parsed = JSON.parse(entry.text) as unknown;
        valid = typeof parsed === 'object' && parsed !== null;
      } catch {
        valid = false;
      }
    }
    return {
      key: entry.key,
      url: entry.url,
      status: entry.status,
      found: entry.status === 200,
      valid,
    };
  });
}
