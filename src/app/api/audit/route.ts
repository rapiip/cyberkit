import { NextResponse } from 'next/server';
import dns from 'dns';
import tls from 'tls';
import type { Finding } from '@/lib/tools/types';
import {
  assertAllowedOutboundPort,
  consumeRateLimit,
  errorResponse,
  fetchPublicHttpWithRedirects,
  getHeaderValues,
  jsonError,
  normalizeTargetUrl,
  OUTBOUND_LIMITS,
  parseJsonBody,
  rateLimitResponse,
  readTextResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';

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

type CheckStatus = 'pass' | 'warn' | 'fail' | 'error';
type Severity = Finding['severity'];
type Confidence = Finding['confidence'];

interface AuditCheck {
  name: string;
  status: CheckStatus;
  message: string;
  details: string;
}

interface AuditFinding extends Finding {
  weight: number;
}

interface BaselineTls {
  protocol?: string;
  /**
   * The audit UI stores the negotiated cipher as a plain string, while the route
   * exposes `tls.cipher` as the object returned by `TLSSocket.getCipher()`.
   * Accepting both keeps a session baseline captured in the browser usable.
   */
  cipher?: string | { name?: string; standardName?: string } | null;
  validTo?: string;
}

interface BaselineInput {
  score?: number;
  hostname?: string;
  url?: string;
  scanDepth?: string;
  findings?: Array<{ id?: string; severity?: string }>;
  headers?: Record<string, string>;
  redirectChain?: Array<{ url?: string; status?: number; location?: string }>;
  tls?: BaselineTls;
  resourceInventory?: { origins?: string[] };
  supportFiles?: Record<string, { status?: number; found?: boolean }>;
}

const BASELINE_LIMITS = {
  findings: 500,
  headers: 200,
  origins: 200,
  redirects: 20,
  idLength: 160,
} as const;

const FINDING_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function limitedString(value: unknown, maxLength = 512) {
  return typeof value === 'string' ? value.slice(0, maxLength) : undefined;
}

function finiteNumber(value: unknown) {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

function baselineCipherName(tls: BaselineTls | undefined) {
  if (!tls) return null;
  if (typeof tls.cipher === 'string') return tls.cipher || null;
  if (tls.cipher) return tls.cipher.name ?? tls.cipher.standardName ?? null;
  return null;
}

function baselineHostname(baseline: BaselineInput) {
  if (baseline.hostname) return baseline.hostname.toLowerCase();
  if (baseline.url) {
    try {
      return new URL(baseline.url).hostname.toLowerCase();
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Normalizes a caller-supplied baseline.
 *
 * The baseline travels from the browser session as request JSON, so every field
 * is untrusted. Unknown shapes are dropped rather than trusted: an unvalidated
 * payload previously made the diff crash (`baseline.resourceInventory.origins`
 * assumed an array) or produced a fabricated score delta from a non-numeric
 * score.
 */
function sanitizeBaseline(value: unknown): BaselineInput | undefined {
  const record = asRecord(value);
  if (!record) return undefined;

  const baseline: BaselineInput = {};
  const targetRecord = asRecord(record.target) ?? {};

  const score = finiteNumber(record.score);
  if (score !== undefined && score >= 0 && score <= 100) baseline.score = score;

  const hostname = limitedString(record.hostname, 253) ?? limitedString(targetRecord.hostname, 253);
  if (hostname?.trim()) baseline.hostname = hostname.trim();

  const url = limitedString(record.url, 2048) ?? limitedString(targetRecord.url, 2048);
  if (url?.trim()) baseline.url = url.trim();

  const depth = limitedString(record.scanDepth, 16) ?? limitedString(targetRecord.scanDepth, 16);
  if (depth === 'deep' || depth === 'standard') baseline.scanDepth = depth;

  if (Array.isArray(record.findings)) {
    const findings: Array<{ id: string; severity?: string }> = [];
    for (const entry of record.findings.slice(0, BASELINE_LIMITS.findings)) {
      const findingRecord = typeof entry === 'string' ? null : asRecord(entry);
      const id = limitedString(findingRecord?.id, BASELINE_LIMITS.idLength)?.trim();
      if (!id) continue;
      const severity = limitedString(findingRecord?.severity, 16)?.toLowerCase();
      findings.push(severity && FINDING_SEVERITIES.has(severity) ? { id, severity } : { id });
    }
    baseline.findings = findings;
  }

  const headerRecord = asRecord(record.headers);
  if (headerRecord) {
    const headers: Record<string, string> = {};
    let stored = 0;
    for (const [key, headerValue] of Object.entries(headerRecord)) {
      if (stored >= BASELINE_LIMITS.headers) break;
      const stringValue = typeof headerValue === 'string'
        ? headerValue
        : typeof headerValue === 'number'
          ? String(headerValue)
          : null;
      if (stringValue === null) continue;
      headers[key.toLowerCase().slice(0, 128)] = stringValue.slice(0, 4096);
      stored += 1;
    }
    baseline.headers = headers;
  }

  if (Array.isArray(record.redirectChain)) {
    baseline.redirectChain = record.redirectChain
      .slice(0, BASELINE_LIMITS.redirects)
      .flatMap((entry) => {
        const hop = asRecord(entry);
        if (!hop) return [];
        const hopUrl = limitedString(hop.url, 2048);
        const status = finiteNumber(hop.status);
        if (hopUrl === undefined && status === undefined) return [];
        return [{
          url: hopUrl ?? '',
          status: status === undefined ? undefined : Math.trunc(status),
          location: limitedString(hop.location, 2048),
        }];
      });
  }

  const tlsRecord = asRecord(record.tls);
  if (tlsRecord) {
    const tls: BaselineTls = {};
    const protocol = limitedString(tlsRecord.protocol, 32);
    if (protocol !== undefined) tls.protocol = protocol;
    if (typeof tlsRecord.cipher === 'string') {
      tls.cipher = tlsRecord.cipher.slice(0, 128);
    } else if (tlsRecord.cipher === null) {
      tls.cipher = null;
    } else {
      const cipherRecord = asRecord(tlsRecord.cipher);
      if (cipherRecord) {
        tls.cipher = {
          name: limitedString(cipherRecord.name, 128),
          standardName: limitedString(cipherRecord.standardName, 128),
        };
      }
    }
    const validTo = limitedString(tlsRecord.validTo, 64);
    if (validTo !== undefined) tls.validTo = validTo;
    baseline.tls = tls;
  }

  const inventory = asRecord(record.resourceInventory);
  if (inventory && Array.isArray(inventory.origins)) {
    const origins: string[] = [];
    for (const entry of inventory.origins.slice(0, BASELINE_LIMITS.origins)) {
      if (typeof entry !== 'string' || !entry.trim()) continue;
      origins.push(entry.trim().slice(0, 512));
    }
    baseline.resourceInventory = { origins };
  }

  const supportFiles = asRecord(record.supportFiles);
  if (supportFiles) {
    const files: Record<string, { status: number; found: boolean }> = {};
    let stored = 0;
    for (const [key, entry] of Object.entries(supportFiles)) {
      if (stored >= 16) break;
      const fileRecord = asRecord(entry);
      if (!fileRecord) continue;
      const status = finiteNumber(fileRecord.status);
      files[key.slice(0, 64)] = { status: status === undefined ? 0 : Math.trunc(status), found: fileRecord.found === true };
      stored += 1;
    }
    baseline.supportFiles = files;
  }

  return Object.keys(baseline).length > 0 ? baseline : undefined;
}

const SCORE_WEIGHTS = {
  https: 10,
  tls: 12,
  hsts: 8,
  csp: 10,
  clickjacking: 6,
  nosniff: 6,
  referrerPolicy: 4,
  permissionsPolicy: 4,
  crossOriginIsolation: 8,
  cors: 8,
  cookies: 8,
  securityTxt: 6,
  robots: 4,
  mixedContent: 6,
  serverDisclosure: 2,
  cacheControl: 3,
} as const;

function scoreToGrade(score: number) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

function makeFinding(
  id: string,
  title: string,
  severity: Severity,
  confidence: Confidence,
  evidence: string,
  remediation: string,
  source: string,
  references: string[],
  weight: number
): AuditFinding {
  return { id, title, severity, confidence, evidence, remediation, source, references, weight };
}

function certField(value: string | string[] | undefined) {
  if (Array.isArray(value)) return value.join(', ');
  return value;
}

interface ParsedTag {
  name: string;
  attributes: Record<string, string>;
}

/**
 * Parses start tags into an attribute map.
 *
 * Attribute order is not defined by HTML, so `integrity` may appear before or
 * after `src`, and unquoted or boolean attributes are legal. A positional regex
 * misses those cases, which is why tag attributes are parsed rather than matched.
 */
function parseTagAttributes(source: string) {
  const attributes: Record<string, string> = {};
  const pattern = /([a-zA-Z_:][-\w:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  for (const match of source.matchAll(pattern)) {
    const name = match[1].toLowerCase();
    if (name in attributes) continue;
    attributes[name] = match[2] ?? match[3] ?? match[4] ?? '';
  }
  return attributes;
}

function parseHtmlTags(body: string) {
  const tags: ParsedTag[] = [];
  // Quoted segments are consumed whole so a `>` inside an attribute value does
  // not terminate the tag early.
  const pattern = /<([a-zA-Z][\w:-]*)((?:"[^"]*"|'[^']*'|[^>"'])*)>/g;
  for (const match of body.matchAll(pattern)) {
    tags.push({ name: match[1].toLowerCase(), attributes: parseTagAttributes(match[2]) });
  }
  return tags;
}

const NON_HTTP_URL = /^(?:data|blob|javascript|mailto|tel|about|file):/i;

/** Resolves a reference against the page URL, including protocol-relative ones. */
function resolveHttpReference(value: string | undefined, baseUrl: string) {
  const trimmed = (value ?? '').trim();
  if (!trimmed || trimmed.startsWith('#') || NON_HTTP_URL.test(trimmed)) return null;
  try {
    const resolved = new URL(trimmed, baseUrl);
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') return null;
    resolved.hash = '';
    return resolved;
  } catch {
    return null;
  }
}

function srcsetCandidates(value: string) {
  return value
    .split(',')
    .map((entry) => entry.trim().split(/\s+/)[0])
    .filter(Boolean);
}

const RESOURCE_ATTRIBUTES: Record<string, readonly string[]> = {
  script: ['src'],
  link: ['href'],
  img: ['src', 'srcset'],
  source: ['src', 'srcset'],
  iframe: ['src'],
  frame: ['src'],
  video: ['src', 'poster'],
  audio: ['src'],
  track: ['src'],
  embed: ['src'],
  object: ['data'],
  form: ['action'],
};

const RESOURCE_LINK_RELS = new Set([
  'stylesheet',
  'preload',
  'modulepreload',
  'prefetch',
  'prerender',
  'manifest',
  'icon',
  'apple-touch-icon',
  'mask-icon',
]);

interface SriEntry {
  kind: 'script' | 'stylesheet';
  url: string;
  hasIntegrity: boolean;
  crossorigin: boolean;
}

interface HtmlAnalysis {
  origins: string[];
  iframeOrigins: string[];
  scripts: string[];
  stylesheets: string[];
  images: string[];
  forms: string[];
  insecureReferences: string[];
  insecureForms: string[];
  inlineScripts: number;
  sri: { covered: number; eligible: number; missing: string[] };
  generator: string | null;
  sourceMaps: string[];
}

function hasSriHash(attributes: Record<string, string>) {
  return (attributes.integrity ?? '').trim().length > 0;
}

/**
 * Passive resource inventory for a single retrieved document.
 *
 * Subresource Integrity is evaluated per external `<script>`/`<link>` tag: one
 * `integrity` attribute elsewhere on the page must not mark a different asset as
 * covered, and a protocol-relative URL is still a cross-origin load. Integrity is
 * only meaningful for cross-origin assets, so same-origin references are counted
 * in the inventory but excluded from the SRI denominator.
 */
function analyzeHtmlDocument(body: string, pageUrl: string): HtmlAnalysis {
  const pageOrigin = new URL(pageUrl).origin;
  const tags = parseHtmlTags(body);
  const origins = new Set<string>();
  const iframeOrigins = new Set<string>();
  const scripts: string[] = [];
  const stylesheets: string[] = [];
  const images: string[] = [];
  const forms: string[] = [];
  const insecureReferences: string[] = [];
  const insecureForms: string[] = [];
  const sriEntries: SriEntry[] = [];
  let inlineScripts = 0;
  let generator: string | null = null;

  const push = (list: string[], value: string) => {
    if (!list.includes(value)) list.push(value);
  };

  for (const tag of tags) {
    const attributes = tag.attributes;
    if (tag.name === 'script' && !('src' in attributes)) inlineScripts += 1;
    if (tag.name === 'meta' && (attributes.name || '').trim().toLowerCase() === 'generator' && !generator) {
      generator = (attributes.content || '').trim().slice(0, 120) || null;
    }

    const attributeNames = RESOURCE_ATTRIBUTES[tag.name];
    if (!attributeNames) continue;

    const relTokens = tag.name === 'link'
      ? new Set((attributes.rel || '').toLowerCase().split(/\s+/).filter(Boolean))
      : null;
    if (relTokens && ![...relTokens].some((rel) => RESOURCE_LINK_RELS.has(rel))) continue;

    for (const attribute of attributeNames) {
      const rawValue = attributes[attribute];
      if (rawValue === undefined) continue;
      const candidates = attribute === 'srcset' ? srcsetCandidates(rawValue) : [rawValue];
      for (const candidate of candidates) {
        const resolved = resolveHttpReference(candidate, pageUrl);
        if (!resolved) continue;
        const url = resolved.toString();
        const external = resolved.origin !== pageOrigin;
        if (external) origins.add(resolved.origin);
        if (resolved.protocol === 'http:' && tag.name !== 'form') push(insecureReferences, url);
        if (tag.name === 'script' && external) push(scripts, url);
        if (tag.name === 'iframe' && external) iframeOrigins.add(resolved.origin);
        if (tag.name === 'link' && attribute === 'href' && relTokens?.has('stylesheet')) push(stylesheets, url);
        if (tag.name === 'img' && attribute === 'src') push(images, url);
        if (tag.name === 'form' && attribute === 'action') {
          push(forms, url);
          if (resolved.protocol === 'http:') push(insecureForms, url);
        }
      }
    }
  }

  for (const tag of tags) {
    const isScript = tag.name === 'script';
    const isStylesheet = tag.name === 'link'
      && (tag.attributes.rel || '').toLowerCase().split(/\s+/).includes('stylesheet');
    if (!isScript && !isStylesheet) continue;
    const resolved = resolveHttpReference(isScript ? tag.attributes.src : tag.attributes.href, pageUrl);
    if (!resolved || resolved.origin === pageOrigin) continue;
    sriEntries.push({
      kind: isScript ? 'script' : 'stylesheet',
      url: resolved.toString(),
      hasIntegrity: hasSriHash(tag.attributes),
      crossorigin: 'crossorigin' in tag.attributes,
    });
  }

  const missing = sriEntries.filter((entry) => !entry.hasIntegrity).map((entry) => entry.url);
  return {
    origins: [...origins].slice(0, 40),
    iframeOrigins: [...iframeOrigins].slice(0, 20),
    scripts: scripts.slice(0, 25),
    stylesheets: stylesheets.slice(0, 25),
    images: images.slice(0, 25),
    forms: forms.slice(0, 15),
    insecureReferences: insecureReferences.slice(0, 25),
    insecureForms: insecureForms.slice(0, 10),
    inlineScripts,
    sri: {
      covered: sriEntries.length - missing.length,
      eligible: sriEntries.length,
      missing: missing.slice(0, 10),
    },
    generator,
    sourceMaps: [...body.matchAll(/(?:sourceMappingURL=|\.map(?:["'\s]))([^\s"']*)/gi)]
      .map((match) => match[1])
      .slice(0, 5),
  };
}

function parseCsp(policy: string) {
  const directives = new Map<string, string[]>();
  for (const part of policy.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const [name, ...values] = tokens;
    directives.set(name.toLowerCase(), values);
  }
  return directives;
}

/**
 * Evaluates the actual strength of a CSP rather than only its presence.
 *
 * A policy that exists but keeps `unsafe-inline`/`unsafe-eval`, allows `*`, or
 * omits `default-src` provides very little protection, so counting it as a pass
 * would overstate posture. Missing directives are reported as findings with the
 * documented weight so the score and the evidence agree.
 */
function cspWeaknesses(policy: string) {
  const directives = parseCsp(policy);
  const weaknesses: { id: string; message: string; severity: Severity; confidence: Confidence }[] = [];

  const script = directives.get('script-src') ?? directives.get('default-src') ?? [];
  const objectSrc = directives.get('object-src') ?? [];

  if (!directives.has('default-src') && !directives.has('script-src')) {
    weaknesses.push({
      id: 'csp-no-default-src',
      message: 'CSP defines neither default-src nor script-src.',
      severity: 'high',
      confidence: 'high',
    });
  }
  if (script.includes("'unsafe-inline'")) {
    weaknesses.push({
      id: 'csp-unsafe-inline',
      message: "script-src allows 'unsafe-inline', so injected inline scripts can execute.",
      severity: 'high',
      confidence: 'high',
    });
  }
  if (script.includes("'unsafe-eval'")) {
    weaknesses.push({
      id: 'csp-unsafe-eval',
      message: "script-src allows 'unsafe-eval', so string-to-code evaluation is permitted.",
      severity: 'medium',
      confidence: 'high',
    });
  }
  if (script.includes('*') || script.includes('http:') || script.includes('https:')) {
    weaknesses.push({
      id: 'csp-broad-script-sources',
      message: `script-src allows broad sources: ${script.join(' ')}.`,
      severity: 'medium',
      confidence: 'high',
    });
  }
  if (directives.has('object-src') && objectSrc.length === 0) {
    weaknesses.push({
      id: 'csp-empty-object-src',
      message: 'object-src is declared with no values.',
      severity: 'low',
      confidence: 'medium',
    });
  }
  if (!directives.has('object-src') && !script.includes("'none'")) {
    weaknesses.push({
      id: 'csp-object-src-missing',
      message: "object-src is not restricted to 'none'.",
      severity: 'low',
      confidence: 'medium',
    });
  }
  if (!directives.has('base-uri')) {
    weaknesses.push({
      id: 'csp-base-uri-missing',
      message: 'base-uri is not restricted, so injected <base> tags can rewrite relative URLs.',
      severity: 'low',
      confidence: 'medium',
    });
  }
  if (!directives.has('frame-ancestors')) {
    weaknesses.push({
      id: 'csp-frame-ancestors-missing',
      message: 'frame-ancestors is not set, so framing protection depends on X-Frame-Options alone.',
      severity: 'low',
      confidence: 'medium',
    });
  }

  return weaknesses;
}

function hstsQuality(value: string) {
  const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(value);
  const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
  return {
    maxAge,
    includeSubDomains: /includeSubDomains/i.test(value),
    preload: /preload/i.test(value),
    shortMaxAge: maxAge > 0 && maxAge < 15_552_000,
    zeroMaxAge: maxAge === 0,
  };
}

function cookieFlags(cookie: string) {
  return {
    secure: /;\s*secure\b/i.test(cookie),
    httpOnly: /;\s*httponly\b/i.test(cookie),
    sameSite: /;\s*samesite=(strict|lax|none)\b/i.exec(cookie)?.[1]?.toLowerCase() ?? null,
  };
}

type DnsLookupState = 'found' | 'empty' | 'failed';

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

/** Authoritative "no such record" answers, as opposed to a lookup that failed. */
const DNS_EMPTY_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENONAME', 'NXDOMAIN', 'NOTFOUND']);
const DNS_TRANSIENT_CODES = new Set(['ETIMEOUT', 'ESERVFAIL', 'EREFUSED', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET']);

function dnsErrorCode(error: unknown) {
  const code = (error as { code?: unknown } | null | undefined)?.code;
  return typeof code === 'string' ? code.toUpperCase() : '';
}

/**
 * Runs one resolver call under a bounded deadline.
 *
 * A rejected lookup is not evidence that a record is absent: the resolver may be
 * unreachable, refused, servfail, or too slow. Only an authoritative empty answer
 * (`ENODATA`/`ENOTFOUND`) is reported as `empty`; everything else is `failed` so
 * callers refuse to claim a record is missing. The timer is always cleared, which
 * the previous `Promise.race` helper never did — every audit left one pending
 * timer per lookup, and every strictly-empty posture was indistinguishable from a
 * resolver failure.
 */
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
  fallbackOperation?: () => Promise<T[]>,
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
          error: fallbackError instanceof Error ? fallbackError.message : `DNS ${label} lookup failed`,
        };
      }
    }

    return {
      state: 'failed',
      values: [],
      error: error instanceof Error ? error.message : `DNS ${label} lookup failed`,
    };
  }
}

interface DnsPosture {
  spf: string[];
  dmarc: string | null;
  mx: string[];
  caa: Array<{ issue: string | null; issuewild: string | null }>;
  dnssec: 'not-verifiable-by-authoritative-resolver';
  lookups: { txt: DnsLookupState; mx: DnsLookupState; caa: DnsLookupState; dmarc: DnsLookupState };
  incomplete: boolean;
}

interface DnsCheckResult {
  success: boolean;
  addresses: string[];
  lookupFailed: boolean;
  lookupStates: { a: DnsLookupState; aaaa: DnsLookupState };
  posture: DnsPosture | null;
  errors: string[];
}

async function checkDns(hostname: string, deep = false): Promise<DnsCheckResult> {
  const [a, aaaa] = await Promise.all([
    resolveDnsRecords('A', () => dnsPromises.resolve4(hostname), () => getFallbackDnsResolver().resolve4(hostname)),
    resolveDnsRecords('AAAA', () => dnsPromises.resolve6(hostname), () => getFallbackDnsResolver().resolve6(hostname)),
  ]);
  const addresses = [...a.values, ...aaaa.values];
  const lookupFailed = a.state === 'failed' && aaaa.state === 'failed';
  const lookupStates = { a: a.state, aaaa: aaaa.state };
  const errors = [a.error, aaaa.error].filter((value): value is string => Boolean(value));

  if (!deep) {
    return { success: addresses.length > 0, addresses, lookupFailed, lookupStates, posture: null, errors };
  }

  // Mail/CAA lookups are best-effort and bounded by the same resolver budget.
  const [txt, mx, caa, dmarc] = await Promise.all([
    resolveDnsRecords('TXT', () => dnsPromises.resolveTxt(hostname), () => getFallbackDnsResolver().resolveTxt(hostname)),
    resolveDnsRecords('MX', () => dnsPromises.resolveMx(hostname), () => getFallbackDnsResolver().resolveMx(hostname)),
    resolveDnsRecords('CAA', () => dnsPromises.resolveCaa(hostname), () => getFallbackDnsResolver().resolveCaa(hostname)),
    resolveDnsRecords('DMARC TXT', () => dnsPromises.resolveTxt(`_dmarc.${hostname}`), () => getFallbackDnsResolver().resolveTxt(`_dmarc.${hostname}`)),
  ]);
  const flattenTxt = (entry: string | string[]) => (Array.isArray(entry) ? entry.join('') : String(entry));
  const txtValues = txt.values.map(flattenTxt);
  const dmarcValues = dmarc.values.map(flattenTxt);
  const posture: DnsPosture = {
    spf: txtValues.filter((value) => /^v=spf1\b/i.test(value)),
    dmarc: dmarcValues.find((value) => /^v=dmarc1\b/i.test(value)) ?? null,
    // A null MX (RFC 7505) uses an empty exchange; keep only real hosts so the
    // posture reports "no inbound mail" instead of an empty-string MX.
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


type CertificateKeyType = 'rsa' | 'ec' | 'dsa' | 'ed25519' | 'ed448' | 'unknown';

/**
 * Minimum acceptable key size per algorithm.
 *
 * A single 2048-bit threshold is wrong for EC certificates: a P-256 key is 256
 * bits and strong, while a 256-bit RSA key would be broken. The key size is only
 * meaningful together with the algorithm, so both must be reported.
 */
const KEY_MINIMUM_BITS: Record<CertificateKeyType, number | null> = {
  rsa: 2048,
  dsa: 2048,
  ec: 256,
  ed25519: 256,
  ed448: 456,
  unknown: null,
};

/** DER-encoded algorithm identifier OIDs that may prefix a SubjectPublicKeyInfo. */
const SPKI_ALGORITHM_OIDS: Array<{ der: string; type: CertificateKeyType }> = [
  { der: '06092a864886f70d010101', type: 'rsa' },
  { der: '06072a8648ce3d0201', type: 'ec' },
  { der: '06072a8648ce380401', type: 'dsa' },
  { der: '06032b6570', type: 'ed25519' },
  { der: '06032b6571', type: 'ed448' },
];

function certificateKeyType(cert: tls.PeerCertificate): CertificateKeyType {
  if (cert.asn1Curve || cert.nistCurve) return 'ec';
  if (cert.pubkey && cert.pubkey.length > 0) {
    const der = Buffer.from(cert.pubkey).toString('hex');
    for (const entry of SPKI_ALGORITHM_OIDS) {
      if (der.includes(entry.der)) return entry.type;
    }
  }
  if (cert.modulus || cert.exponent) return 'rsa';
  return 'unknown';
}

/**
 * Certificate identity matching through Node's own verifier.
 *
 * `tls.checkServerIdentity` implements the RFC 6125 matching rules the TLS stack
 * already uses, including SAN precedence, single-label wildcard rules, and IP SAN
 * comparison. The previous hand-rolled suffix comparison accepted hosts a client
 * would reject (for example `a.b.example.com` against `*.example.com`) and
 * ignored IP address SANs entirely.
 */
function hostnameCoverage(hostname: string, cert: tls.PeerCertificate) {
  try {
    const failure = tls.checkServerIdentity(hostname, cert);
    return { covered: failure ? false : true, error: failure ? failure.message : null } as {
      covered: boolean | null;
      error: string | null;
    };
  } catch (error) {
    // Malformed certificate fields are an analysis limitation, not a mismatch.
    return {
      covered: null,
      error: error instanceof Error ? error.message : 'Certificate identity could not be evaluated',
    };
  }
}

type OcspStapleStatus = 'stapled' | 'not-stapled' | 'unavailable';

/** Responder URLs baked into the certificate. Presence says nothing about stapling. */
function ocspResponderUrls(cert: tls.PeerCertificate) {
  const entries = cert.infoAccess?.OCSP;
  const values = Array.isArray(entries) ? entries : entries ? [String(entries)] : [];
  return [...new Set(values.map((entry) => entry.trim()).filter((entry) => /^https?:\/\//i.test(entry)))].slice(0, 5);
}

/**
 * Stapling is only known from the handshake itself.
 *
 * An `infoAccess.OCSP` entry is part of the certificate and is present whether or
 * not the server staples a response, so it can never be used as evidence. The
 * client must ask for the status (`requestOCSP`) and observe the `OCSPResponse`
 * event; otherwise the answer is genuinely unavailable.
 */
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

interface TlsDetails {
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

interface TlsProbe {
  success: boolean;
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

async function checkTls(hostname: string, isHttps: boolean, targetPort: number): Promise<TlsProbe> {
  if (!isHttps) return { success: false, error: 'Not using HTTPS' };
  const port = assertAllowedOutboundPort(targetPort);
  const [address] = await resolveAndBlockPrivateIp(hostname);
  return new Promise<TlsProbe>((resolve) => {
    let settled = false;
    let ocspObserved = false;
    const finish = (result: TlsProbe) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };
    // `requestOCSP` is a real TLS connect option but is missing from the bundled
    // type definitions, so the option object is asserted rather than stripped.
    const connectOptions = {
      host: address,
      port,
      servername: hostname,
      rejectUnauthorized: false,
      requestOCSP: true,
    } as tls.ConnectionOptions;
    const socket = tls.connect(
      connectOptions,
      () => {
        try {
          const cert = socket.getPeerCertificate(true);
          const cipher = socket.getCipher();
          const protocol = socket.getProtocol();
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;
          if (!cert || Object.keys(cert).length === 0) {
            socket.destroy();
            finish({ success: false, error: 'No certificate returned' });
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
          const coverage = hostnameCoverage(hostname, cert);
          const keyType = certificateKeyType(cert);
          const minimumKeyBits = KEY_MINIMUM_BITS[keyType];
          const bits = typeof cert.bits === 'number' ? cert.bits : null;
          const signatureAlgorithm = (cert as unknown as { sigalg?: string }).sigalg ?? null;
          const validTo = isoDate(cert.valid_to);
          const daysRemaining = validTo
            ? Math.ceil((new Date(validTo).getTime() - Date.now()) / 86_400_000)
            : null;
          const cipherName = String(cipher?.name || cipher?.standardName || '');
          const ocspStatus = ocspStapleStatus(true, ocspObserved, true);

          socket.destroy();
          finish({
            success: Boolean(authorized && protocol),
            protocol: protocol || '',
            cipher,
            validTo,
            validFrom: isoDate(cert.valid_from),
            issuer: certField(cert.issuer?.O) || certField(cert.issuer?.CN) || 'Unknown issuer',
            subject: certField(cert.subject?.CN) || certField(cert.subject?.O) || hostname,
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
              weakCipher: /\b(RC4|3DES|DES|NULL|EXPORT|MD5)\b/i.test(cipherName),
              weakKey: bits !== null && minimumKeyBits !== null && bits < minimumKeyBits,
            },
          });
        } catch (error) {
          socket.destroy();
          finish({ success: false, error: error instanceof Error ? error.message : 'Certificate could not be parsed' });
        }
      }
    );
    // Registered before the handshake completes so a stapled response is not missed.
    socket.on('OCSPResponse', (response: Buffer) => {
      if (response && response.length > 0) ocspObserved = true;
    });
    socket.setTimeout(TIMEOUTS.tlsMs);
    socket.on('timeout', () => {
      socket.destroy();
      finish({ success: false, error: 'TLS connection timeout' });
    });
    socket.on('error', () => {
      socket.destroy();
      finish({ success: false, error: 'TLS handshake failed' });
    });
  });
}


async function fetchWebSnapshot(targetUrl: URL) {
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
      headers[key.toLowerCase()] = value;
    });
    const contentType = response.headers.get('content-type');
    const body = contentType && /text\/html|application\/xhtml\+xml/i.test(contentType)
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
  } catch (error) {
    return {
      success: false,
      error: error instanceof Error ? error.message : 'HTTP fetch failed',
      status: 0,
      headers: {} as Record<string, string>,
      body: '',
      finalUrl: targetUrl.toString(),
      redirectChain: [] as Array<{ url: string; status: number; location?: string }>,
      setCookies: [] as string[],
    };
  }
}

async function checkCorsPolicy(targetUrl: URL) {
  const origins = ['https://evil.example.com', 'null'] as const;
  const probes = await Promise.allSettled(
    origins.map(async (origin) => {
      const { response } = await fetchPublicHttpWithRedirects(
        targetUrl,
        {
          method: 'OPTIONS',
          headers: {
            Origin: origin,
            'Access-Control-Request-Method': 'GET',
            'Access-Control-Request-Headers': 'content-type',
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

async function checkSupportFiles(targetUrl: URL, deep = false) {
  const origin = `${targetUrl.protocol}//${targetUrl.host}`;
  const checks = [
    { key: 'robots', url: new URL('/robots.txt', origin) },
    { key: 'security', url: new URL('/.well-known/security.txt', origin) },
    ...(deep
      ? [
          { key: 'sitemap', url: new URL('/sitemap.xml', origin) },
          { key: 'changePassword', url: new URL('/.well-known/change-password', origin) },
        ]
      : []),
  ] as const;
  const settled = await Promise.allSettled(
    checks.map(async (item) => {
      const { response } = await fetchPublicHttpWithRedirects(
        item.url,
        { headers: { 'User-Agent': 'CyberKitAudit/1.0', Accept: 'text/plain,*/*;q=0.1' } },
        TIMEOUTS.httpMs
      );
      const text = response.ok
        ? await readTextResponse(response, { allowedContentTypes: [/text\/plain/i, /text\//i], limitBytes: 64 * 1024 })
        : '';
      return { key: item.key, status: response.status, text };
    })
  );
  const map = Object.fromEntries(
    settled.map((result, index) => {
      const fallback = { key: checks[index].key, status: 0, text: '' };
      return [
        checks[index].key,
        result.status === 'fulfilled' ? result.value : fallback,
      ];
    })
  ) as Record<
    'robots' | 'security' | 'sitemap' | 'changePassword',
    { key: string; status: number; text: string }
  >;
  return map;
}

interface SnapshotInput {
  headers: Record<string, string>;
  redirectChain: Array<{ url: string; status: number; location?: string }>;
  tls: { protocol: string; cipher: string; validTo: string };
  resourceInventory: { origins: string[] };
  supportFiles: Record<string, { status: number; found: boolean }>;
}

const DIFFED_HEADERS = [
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'cache-control',
  'server',
  'access-control-allow-origin',
] as const;

const CSP_DIRECTIVES_OF_INTEREST = [
  'default-src',
  'script-src',
  'object-src',
  'base-uri',
  'frame-ancestors',
  'form-action',
  'img-src',
  'connect-src',
] as const;

/**
 * Structural comparison against the previous run.
 *
 * Finding IDs alone hide drift: a site can keep the same findings while silently
 * dropping a CSP directive or adding an external script origin. Comparing the
 * captured snapshot makes those changes visible instead of assuming stability.
 */
function diffSnapshot(snapshot: SnapshotInput, baseline?: BaselineInput) {
  if (!baseline) return null;
  const previousHeaders = baseline.headers || {};
  const previousTls = baseline.tls || {};
  const previousOrigins = new Set(baseline.resourceInventory?.origins || []);
  const currentOrigins = new Set(snapshot.resourceInventory.origins);
  const previousSupport = baseline.supportFiles || {};

  const headerChanges: Array<{ header: string; before: string | null; after: string | null }> = [];
  for (const header of DIFFED_HEADERS) {
    const before = previousHeaders[header] ?? null;
    const after = snapshot.headers[header] ?? null;
    if (before !== after) headerChanges.push({ header, before, after });
  }

  const previousCsp = parseCsp(previousHeaders['content-security-policy'] || '');
  const currentCsp = parseCsp(snapshot.headers['content-security-policy'] || '');
  const cspChanges: Array<{ directive: string; before: string | null; after: string | null }> = [];
  for (const directive of CSP_DIRECTIVES_OF_INTEREST) {
    const before = previousCsp.get(directive)?.join(' ') ?? null;
    const after = currentCsp.get(directive)?.join(' ') ?? null;
    if (before !== after) cspChanges.push({ directive, before, after });
  }

  const previousHops = (baseline.redirectChain || []).map((hop) => `${hop.status ?? 0} ${hop.url ?? ''}`.trim());
  const currentHops = snapshot.redirectChain.map((hop) => `${hop.status} ${hop.url}`.trim());
  const redirectChanged =
    previousHops.length !== currentHops.length ||
    previousHops.some((hop, index) => hop !== currentHops[index]);

  return {
    headerChanges,
    cspChanges,
    redirectChanged,
    redirects: { before: previousHops, after: currentHops },
    tls: {
      protocol: { before: previousTls.protocol ?? null, after: snapshot.tls.protocol || null },
      cipher: { before: baselineCipherName(previousTls), after: snapshot.tls.cipher || null },
      validTo: { before: previousTls.validTo ?? null, after: snapshot.tls.validTo || null },
    },
    newOrigins: [...currentOrigins].filter((origin) => !previousOrigins.has(origin)),
    removedOrigins: [...previousOrigins].filter((origin) => !currentOrigins.has(origin)),
    supportFiles: Object.entries(snapshot.supportFiles).map(([key, value]) => ({
      key,
      beforeStatus: previousSupport[key]?.status ?? null,
      afterStatus: value.status,
      changed: (previousSupport[key]?.status ?? null) !== value.status,
    })),
  };
}

/**
 * Additional standards files fetched only in deep mode.
 *
 * These are fixed same-origin paths that the site may publish deliberately. They
 * are read once each, never discovered or fuzzed, so the request footprint stays
 * deterministic and remains inside the origin the user submitted.
 */
async function checkStandardsFiles(targetUrl: URL) {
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

interface BaselineContext {
  hostname: string;
  scanDepth: 'standard' | 'deep';
}

/**
 * Reduces fetched standards files to what the UI needs.
 *
 * The bodies are read to judge validity, but they never need to leave the server:
 * the response only carries presence and parse outcome, so an unrelated large or
 * hostile body cannot inflate the audit payload.
 */
function summarizeStandardsFiles(
  entries: Awaited<ReturnType<typeof checkStandardsFiles>>
) {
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

/**
 * Compares the current run against a sanitized baseline.
 *
 * Findings and score deltas are only meaningful for the same target at the same
 * depth: a deeper run legitimately produces findings a standard run cannot, and a
 * baseline for another host describes a different system. Both limits are
 * reported instead of being silently treated as a regression.
 */
function compareWithBaseline(
  score: number,
  findings: AuditFinding[],
  baseline: BaselineInput | undefined,
  context: BaselineContext
) {
  if (!baseline) return null;
  const previousFindings = baseline.findings ?? [];
  const previousIds = new Set(previousFindings.map((item) => item.id).filter((value): value is string => Boolean(value)));
  const currentIds = new Set(findings.map((finding) => finding.id));
  const introduced = findings.filter((finding) => !previousIds.has(finding.id));
  const resolved = previousFindings.filter((finding) => finding.id && !currentIds.has(finding.id));
  const previousHostname = baselineHostname(baseline);
  const targetMatches = previousHostname ? previousHostname === context.hostname.toLowerCase() : null;
  const depthMatches = baseline.scanDepth ? baseline.scanDepth === context.scanDepth : null;
  const comparable = targetMatches !== false && depthMatches !== false;

  return {
    scoreDelta: baseline.score === undefined ? null : score - baseline.score,
    introducedCount: introduced.length,
    resolvedCount: resolved.length,
    regression: comparable && introduced.some((finding) => ['critical', 'high'].includes(finding.severity)),
    comparable,
    target: { baseline: previousHostname, current: context.hostname, matches: targetMatches },
    depth: { baseline: baseline.scanDepth ?? null, current: context.scanDepth, matches: depthMatches },
    reason: comparable
      ? null
      : targetMatches === false
        ? 'Baseline was captured for a different target, so the finding diff is informational only.'
        : 'Baseline was captured at a different scan depth, so the finding diff is informational only.',
    introduced,
    resolved,
  };
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ url?: unknown; baseline?: unknown; scanDepth?: unknown }>(request);
    if (typeof body.url !== 'string' || !body.url.trim()) {
      return errorResponse('Invalid URL provided', 400, 'INVALID_URL');
    }

    const targetUrl = normalizeTargetUrl(body.url);
    const hostname = targetUrl.hostname;
    const rate = await consumeRateLimit(request, hostname, {
      endpoint: 'audit',
      ipLimit: 20,
      targetLimit: 4,
      windowMs: 60_000,
      cooldownMs: 10_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    await resolveAndBlockPrivateIp(hostname);
    const isHttps = targetUrl.protocol === 'https:';
    const baseline = sanitizeBaseline(body.baseline);
    // Deep mode adds passive HTML/X.509/DNS analysis on the same single target.
    // It never probes extra ports, paths, or subdomains, so the endpoint stays a
    // posture auditor rather than an active attack surface scanner.
    const deep = body.scanDepth === 'deep';

    const [dnsResult, tlsResult, webResult, fileResults, corsProbes, standardsResults] = await Promise.all([
      checkDns(hostname, deep),
      checkTls(hostname, isHttps, Number(targetUrl.port || 443)),
      fetchWebSnapshot(targetUrl),
      checkSupportFiles(targetUrl, deep),
      deep ? checkCorsPolicy(targetUrl) : Promise.resolve([]),
      deep ? checkStandardsFiles(targetUrl) : Promise.resolve([]),
    ]);

    const findings: AuditFinding[] = [];
    const headers = webResult.headers || {};
    const checks: AuditCheck[] = [];
    const htmlAnalysis = webResult.success && webResult.body
      ? analyzeHtmlDocument(webResult.body, webResult.finalUrl)
      : null;

    if (deep && dnsResult.posture) {
      const { spf, dmarc, mx, caa, lookups } = dnsResult.posture;
      // A lookup that did not complete says nothing about publication, so absence
      // is only reported when the query itself answered.
      if (spf.length === 0 && lookups.txt !== 'failed') {
        findings.push(makeFinding(
          'spf-missing', 'SPF record is missing', 'medium', 'high',
          `The TXT query for ${hostname} returned no SPF record.`,
          'Publish one SPF policy and terminate it with -all or an intentionally documented ~all.',
          `DNS TXT ${hostname}`, ['https://www.rfc-editor.org/rfc/rfc7208'], 0
        ));
      } else if (spf.length > 1) {
        findings.push(makeFinding(
          'spf-multiple', 'Multiple SPF records were found', 'high', 'high',
          `${spf.length} SPF TXT records were returned.`,
          'Merge SPF mechanisms into one record; multiple SPF records cause PermError.',
          `DNS TXT ${hostname}`, ['https://www.rfc-editor.org/rfc/rfc7208'], 0
        ));
      } else if (spf.length === 1 && /\+all\b/i.test(spf[0])) {
        findings.push(makeFinding(
          'spf-plus-all', 'SPF authorizes every sender', 'critical', 'high',
          `SPF: ${spf[0]}`, 'Replace +all with a restrictive terminal mechanism such as -all.',
          `DNS TXT ${hostname}`, ['https://www.rfc-editor.org/rfc/rfc7208'], 0
        ));
      }
      if (!dmarc && lookups.dmarc !== 'failed') {
        findings.push(makeFinding(
          'dmarc-missing', 'DMARC policy is missing', 'medium', 'high',
          `The TXT query for _dmarc.${hostname} returned no DMARC record.`,
          'Publish a DMARC record, start with p=none and reporting, then progressively enforce quarantine/reject.',
          `DNS TXT _dmarc.${hostname}`, ['https://www.rfc-editor.org/rfc/rfc7489'], 0
        ));
      } else if (dmarc && /\bp=none\b/i.test(dmarc)) {
        findings.push(makeFinding(
          'dmarc-monitor-only', 'DMARC is monitor-only', 'low', 'high',
          `DMARC: ${dmarc}`, 'Move toward p=quarantine or p=reject after reviewing aggregate reports.',
          `DNS TXT _dmarc.${hostname}`, ['https://www.rfc-editor.org/rfc/rfc7489'], 0
        ));
      }
      if (lookups.mx === 'found' && mx.length > 0 && caa.length === 0 && lookups.caa !== 'failed') {
        findings.push(makeFinding(
          'caa-missing', 'CAA records are missing for a mail-enabled domain', 'low', 'medium',
          `MX hosts: ${mx.slice(0, 3).join(', ')}. The CAA query returned no record.`,
          'Consider publishing CAA issuer constraints to reduce unauthorized certificate issuance.',
          `DNS CAA ${hostname}`, ['https://www.rfc-editor.org/rfc/rfc8659'], 0
        ));
      }
      if (dnsResult.posture.incomplete) {
        const failedLookups = Object.entries(lookups)
          .filter(([, state]) => state === 'failed')
          .map(([key]) => key);
        findings.push(makeFinding(
          'dns-posture-incomplete',
          'DNS mail posture checks did not complete',
          'info',
          'high',
          `These lookups did not return an answer: ${failedLookups.join(', ')}. No missing-record finding is derived from a failed query.`,
          'Re-run the audit when the resolver is reachable; record absence is only reported after an authoritative empty answer.',
          `DNS ${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc1034'],
          0
        ));
      }
    }

    if (!dnsResult.success) {
      findings.push(
        dnsResult.lookupFailed
          ? makeFinding(
              'dns-lookup-incomplete',
              'DNS address lookup did not complete',
              'info',
              'high',
              `A/AAAA lookups did not complete: ${dnsResult.errors[0] || 'resolver did not answer'}. No claim is made about A/AAAA publication in this run.`,
              'Re-run the audit when the resolver is reachable; a failed lookup is not evidence that the hostname is unpublished.',
              'DNS resolution',
              ['https://www.rfc-editor.org/rfc/rfc1034'],
              0
            )
          : makeFinding(
              'dns-resolution-failed',
              'Hostname did not resolve publicly',
              'critical',
              'high',
              `The A and AAAA queries for ${hostname} answered with no records.`,
              'Verify the hostname, DNS publication, and availability before re-running the audit.',
              'DNS resolution',
              ['https://www.rfc-editor.org/rfc/rfc1034'],
              0
            )
      );
    }

    if (!isHttps) {
      findings.push(
        makeFinding(
          'https-missing',
          'HTTPS is not enforced',
          'critical',
          'high',
          `The requested URL uses ${targetUrl.protocol}.`,
          'Redirect all browser traffic to HTTPS and preload HSTS once the HTTPS configuration is stable.',
          targetUrl.toString(),
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
          SCORE_WEIGHTS.https
        )
      );
    }

    if (isHttps && !tlsResult.success) {
      findings.push(
        makeFinding(
          'tls-invalid',
          'TLS handshake or certificate validation failed',
          'high',
          'high',
          tlsResult.error || tlsResult.authorizationError || 'TLS session was not authorized.',
          'Serve a valid certificate chain, modern TLS configuration, and strong ciphers.',
          hostname,
          ['https://owasp.org/www-project-web-security-testing-guide/'],
          SCORE_WEIGHTS.tls
        )
      );
    }

    if (tlsResult.validTo) {
      const expiresAt = new Date(tlsResult.validTo).getTime();
      const daysRemaining = Math.ceil((expiresAt - Date.now()) / 86_400_000);
      if (Number.isFinite(daysRemaining) && daysRemaining <= 30) {
        findings.push(
          makeFinding(
            daysRemaining < 0 ? 'certificate-expired' : 'certificate-expiring-soon',
            daysRemaining < 0 ? 'TLS certificate has expired' : 'TLS certificate expires within 30 days',
            daysRemaining < 0 ? 'critical' : daysRemaining <= 7 ? 'high' : 'medium',
            'high',
            daysRemaining < 0
              ? `Certificate expired ${Math.abs(daysRemaining)} day(s) ago.`
              : `Certificate expires in ${daysRemaining} day(s) on ${tlsResult.validTo}.`,
            'Renew and deploy the certificate before expiration, then verify the complete trust chain.',
            hostname,
            ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
            0
          )
        );
      }
    }

    if (deep && tlsResult.success && tlsResult.details) {
      const tlsDetails = tlsResult.details;
      if (tlsDetails.hostnameCovered === false) {
        findings.push(
          makeFinding(
            'tls-hostname-mismatch',
            'Certificate does not cover the requested hostname',
            'critical',
            'high',
            `tls.checkServerIdentity rejected ${hostname}: ${tlsDetails.hostnameError || 'no matching SAN or CN'}. SAN entries: ${tlsDetails.subjectAltNames.join(', ') || 'none'}.`,
            'Issue or install a certificate whose SAN set covers the exact hostname, then verify chain trust after deployment.',
            hostname,
            ['https://www.rfc-editor.org/rfc/rfc6125'],
            Math.round(SCORE_WEIGHTS.tls / 2)
          )
        );
      }
      if (tlsDetails.isSelfSigned) {
        findings.push(
          makeFinding(
            'tls-self-signed',
            'Certificate chain is self-signed',
            'high',
            'high',
            `Issuer and subject are identical: ${tlsResult.issuer}.`,
            'Replace the self-signed certificate with one issued by a publicly trusted CA.',
            hostname,
            ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
            0
          )
        );
      }
      if (tlsDetails.weakKey) {
        findings.push(
          makeFinding(
            'tls-weak-key',
            'Certificate uses a weak key length',
            'high',
            'high',
            `${tlsDetails.keyType === 'unknown' ? 'Public key' : `${tlsDetails.keyType.toUpperCase()} key`} size: ${tlsDetails.bits} bits, below the ${tlsDetails.minimumKeyBits}-bit minimum for this algorithm.`,
            tlsDetails.keyType === 'ec'
              ? 'Reissue the certificate on P-256 or a stronger curve.'
              : 'Reissue the certificate with an RSA key of at least 2048 bits, or migrate to ECDSA P-256 or stronger.',
            hostname,
            ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
            0
          )
        );
      }
      if (!tlsDetails.weakKey && tlsDetails.bits !== null && tlsDetails.minimumKeyBits === null) {
        findings.push(
          makeFinding(
            'tls-key-strength-unverified',
            'Certificate key strength could not be evaluated',
            'info',
            'low',
            `Key length ${tlsDetails.bits} bits was reported, but the public key algorithm could not be identified from the certificate.`,
            'Confirm the key algorithm out of band; key length alone is not a measure of strength for every algorithm.',
            hostname,
            ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
            0
          )
        );
      }
      if (tlsDetails.weakCipher) {
        findings.push(
          makeFinding(
            'tls-weak-cipher',
            'Negotiated cipher suite is considered weak',
            'high',
            'high',
            `Cipher: ${tlsResult.cipher?.name || tlsResult.cipher?.standardName || 'unknown'}.`,
            'Remove RC4, 3DES, DES, NULL, EXPORT, and MD5-based suites from the server cipher list.',
            hostname,
            ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
            0
          )
        );
      }
      if (tlsDetails.signatureAlgorithm && /md5|sha1/i.test(tlsDetails.signatureAlgorithm)) {
        findings.push(
          makeFinding(
            'tls-weak-signature',
            'Certificate is signed with a deprecated digest algorithm',
            'medium',
            'high',
            `Signature algorithm: ${tlsDetails.signatureAlgorithm}.`,
            'Reissue the certificate with a SHA-256 or stronger signature algorithm.',
            hostname,
            ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
            0
          )
        );
      }
      if (tlsDetails.ocspStatus === 'not-stapled') {
        findings.push(
          makeFinding(
            'tls-ocsp-not-stapled',
            'Handshake did not carry a stapled OCSP response',
            'info',
            'medium',
            `A status request was sent during the handshake and no OCSPResponse was observed. Certificate responder URL(s): ${tlsDetails.ocspUrls.join(', ') || 'none'}.`,
            'Enable OCSP stapling so clients avoid a separate responder request. An OCSP URL inside the certificate is not evidence of stapling.',
            hostname,
            ['https://www.rfc-editor.org/rfc/rfc6961'],
            0
          )
        );
      }
    }

    if (tlsResult.success && tlsResult.protocol && !/^TLSv1\.[23]$/.test(tlsResult.protocol)) {
      findings.push(
        makeFinding(
          'tls-legacy-protocol',
          'Legacy TLS protocol detected',
          'medium',
          'medium',
          `Negotiated protocol: ${tlsResult.protocol}.`,
          'Disable legacy TLS versions and prefer TLS 1.3 or TLS 1.2 with modern cipher suites.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          Math.round(SCORE_WEIGHTS.tls / 2)
        )
      );
    }

    if (!webResult.success) {
      findings.push(
        makeFinding(
          'http-fetch-failed',
          'HTTP response could not be retrieved',
          'medium',
          'high',
          webResult.error || 'The audit could not fetch the target URL.',
          'Confirm the target answers unauthenticated requests from a datacenter network. Header and cookie controls cannot be graded when no response is retrievable.',
          targetUrl.toString(),
          ['https://developer.mozilla.org/docs/Web/HTTP/Status'],
          Math.round(SCORE_WEIGHTS.csp / 2)
        )
      );
    }

    if (webResult.success && !headers['content-security-policy']) {
      findings.push(
        makeFinding(
          'csp-missing',
          'Content-Security-Policy header is missing',
          'high',
          'high',
          'No Content-Security-Policy header was returned in the main response.',
          'Deploy a restrictive CSP that removes inline script execution and narrows allowed origins.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/CSP'],
          SCORE_WEIGHTS.csp
        )
      );
    }

    const cspPolicy = headers['content-security-policy'] || '';
    if (deep && webResult.success && cspPolicy) {
      for (const weakness of cspWeaknesses(cspPolicy)) {
        findings.push(
          makeFinding(
            weakness.id,
            'Content Security Policy is present but weak',
            weakness.severity,
            weakness.confidence,
            weakness.message,
            "Harden CSP with restrictive default-src/script-src, object-src 'none', base-uri, and frame-ancestors directives. Prefer nonces or hashes over unsafe-inline.",
            webResult.finalUrl,
            ['https://developer.mozilla.org/docs/Web/HTTP/CSP'],
            0
          )
        );
      }
    }

    if (isHttps && webResult.success && !headers['strict-transport-security']) {
      findings.push(
        makeFinding(
          'hsts-missing',
          'Strict-Transport-Security header is missing',
          'medium',
          'high',
          'No HSTS header was returned on the HTTPS response.',
          'Send Strict-Transport-Security with an appropriate max-age and includeSubDomains when safe.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
          SCORE_WEIGHTS.hsts
        )
      );
    }

    if (deep && isHttps && webResult.success && headers['strict-transport-security']) {
      const quality = hstsQuality(headers['strict-transport-security']);
      if (quality.zeroMaxAge || quality.shortMaxAge) {
        findings.push(
          makeFinding(
            quality.zeroMaxAge ? 'hsts-disabled' : 'hsts-short-max-age',
            quality.zeroMaxAge ? 'HSTS is explicitly disabled' : 'HSTS max-age is shorter than six months',
            quality.zeroMaxAge ? 'high' : 'low',
            'high',
            `Strict-Transport-Security: ${headers['strict-transport-security']}.`,
            'Use a durable max-age after validating HTTPS coverage. Add includeSubDomains and preload only when operationally safe.',
            webResult.finalUrl,
            ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
            0
          )
        );
      }
    }

    if (webResult.success && !headers['x-frame-options'] && !/frame-ancestors/i.test(headers['content-security-policy'] || '')) {
      findings.push(
        makeFinding(
          'clickjacking-protection-missing',
          'Clickjacking protection is missing',
          'medium',
          'high',
          'Neither X-Frame-Options nor CSP frame-ancestors was present.',
          'Set X-Frame-Options or frame-ancestors in CSP to restrict framing.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options'],
          SCORE_WEIGHTS.clickjacking
        )
      );
    }

    if (webResult.success && !headers['x-content-type-options']) {
      findings.push(
        makeFinding(
          'nosniff-missing',
          'X-Content-Type-Options header is missing',
          'medium',
          'high',
          'The response did not include X-Content-Type-Options: nosniff.',
          'Send X-Content-Type-Options: nosniff for script, style, and document responses.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options'],
          SCORE_WEIGHTS.nosniff
        )
      );
    }

    // Referrer-Policy carries a documented score weight, so it must be able to
    // produce a finding. Otherwise the weight only inflates the denominator.
    const referrerPolicy = (headers['referrer-policy'] || '').trim().toLowerCase();
    const leakyReferrerPolicies = new Set(['unsafe-url', 'no-referrer-when-downgrade', 'origin-when-cross-origin']);
    if (webResult.success && !referrerPolicy) {
      findings.push(
        makeFinding(
          'referrer-policy-missing',
          'Referrer-Policy header is missing',
          'low',
          'high',
          'The response did not set Referrer-Policy, so the browser default decides how much URL data leaks to third parties.',
          'Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer for sensitive paths.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy'],
          SCORE_WEIGHTS.referrerPolicy
        )
      );
    } else if (referrerPolicy.split(',').every((token) => leakyReferrerPolicies.has(token.trim()))) {
      findings.push(
        makeFinding(
          'referrer-policy-weak',
          'Referrer-Policy leaks referrer data across origins',
          'low',
          'high',
          `Referrer-Policy=${headers['referrer-policy']}.`,
          'Prefer strict-origin-when-cross-origin or no-referrer so full URLs are not sent to other origins.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy'],
          SCORE_WEIGHTS.referrerPolicy
        )
      );
    }

    if (webResult.success && !headers['permissions-policy']) {
      findings.push(
        makeFinding(
          'permissions-policy-missing',
          'Permissions-Policy header is missing',
          'low',
          'medium',
          'The response did not define any browser feature policy restrictions.',
          'Define Permissions-Policy to disable unneeded browser features such as camera, microphone, and geolocation.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy'],
          SCORE_WEIGHTS.permissionsPolicy
        )
      );
    }

    const coop = headers['cross-origin-opener-policy'];
    const coep = headers['cross-origin-embedder-policy'];
    const corp = headers['cross-origin-resource-policy'];
    if (webResult.success && (!coop || !coep || !corp)) {
      findings.push(
        makeFinding(
          'cross-origin-isolation-incomplete',
          'Cross-origin isolation headers are incomplete',
          'low',
          'medium',
          `COOP=${coop || 'missing'}, COEP=${coep || 'missing'}, CORP=${corp || 'missing'}.`,
          'Set COOP, COEP, and CORP deliberately if the site depends on cross-origin isolation or wants stricter embedding/resource controls.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy'],
          SCORE_WEIGHTS.crossOriginIsolation
        )
      );
    }

    const corsOrigin = headers['access-control-allow-origin'];
    const corsCreds = headers['access-control-allow-credentials'];
    const wildcardWithCredentials = corsOrigin === '*' && corsCreds === 'true';
    if (webResult.success && wildcardWithCredentials) {
      // Browsers abort a credentialled cross-origin read when the origin is `*`,
      // so this pair cannot be exploited as-is. It is a contradictory
      // configuration with a low rating rather than a critical exposure.
      findings.push(
        makeFinding(
          'cors-wildcard-credentials',
          'Wildcard CORS origin is combined with credentialed responses',
          'low',
          'high',
          `Access-Control-Allow-Origin=* with Access-Control-Allow-Credentials=true. Browsers reject credentialled reads when the origin is '*', so this combination is not directly exploitable, but it is one allow-list change away from exposing authenticated data.`,
          'Drop Access-Control-Allow-Credentials or return an explicit allow-list of trusted origins; "*" cannot act as an authenticated allow-list.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/CORS'],
          Math.round(SCORE_WEIGHTS.cors / 4)
        )
      );
    }

    const reflectedCors = corsProbes.find((probe) => probe.allowOrigin === probe.origin);
    if (deep && reflectedCors) {
      findings.push(
        makeFinding(
          reflectedCors.allowCredentials ? 'cors-reflection-credentials' : 'cors-origin-reflection',
          reflectedCors.allowCredentials
            ? 'CORS reflects an untrusted origin with credentials enabled'
            : 'CORS reflects an untrusted origin',
          reflectedCors.allowCredentials ? 'critical' : 'high',
          'high',
          `Origin ${reflectedCors.origin} received Access-Control-Allow-Origin=${reflectedCors.allowOrigin}; credentials=${reflectedCors.allowCredentials}.`,
          'Allow only explicit trusted origins, reject null/untrusted origins, and never combine arbitrary origins with credentials.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/CORS'],
          SCORE_WEIGHTS.cors
        )
      );
    }

    const insecureCookies = (webResult.setCookies || []).filter((cookie) => {
      const flags = cookieFlags(cookie);
      return !flags.secure || !flags.httpOnly || !flags.sameSite;
    });
    if (webResult.success && insecureCookies.length > 0) {
      findings.push(
        makeFinding(
          'cookie-flags-missing',
          'One or more cookies are missing Secure, HttpOnly, or SameSite',
          'medium',
          'high',
          insecureCookies.slice(0, 3).join(' | '),
          'Mark session cookies as Secure and HttpOnly, and set an intentional SameSite value.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie'],
          SCORE_WEIGHTS.cookies
        )
      );
    }

    const securityText = fileResults.security;
    if (securityText.status === 200) {
      if (!/^Contact:/mi.test(securityText.text) || !/^Expires:/mi.test(securityText.text)) {
        findings.push(
          makeFinding(
            'securitytxt-invalid',
            'security.txt is present but incomplete',
            'low',
            'medium',
            'security.txt did not include both Contact and Expires directives.',
            'Publish a valid RFC 9116 security.txt with at least Contact and Expires directives.',
            `${targetUrl.origin}/.well-known/security.txt`,
            ['https://www.rfc-editor.org/rfc/rfc9116'],
            SCORE_WEIGHTS.securityTxt
          )
        );
      }
    } else {
      findings.push(
        makeFinding(
          'securitytxt-missing',
          'security.txt is missing',
          'low',
          'medium',
          `/.well-known/security.txt answered HTTP ${securityText.status || 'error'}, so no public disclosure policy could be read.`,
          'Publish a security.txt file for vulnerability disclosure contacts and expectations.',
          `${targetUrl.origin}/.well-known/security.txt`,
          ['https://www.rfc-editor.org/rfc/rfc9116'],
          SCORE_WEIGHTS.securityTxt
        )
      );
    }

    const robotsText = fileResults.robots;
    if (robotsText.status === 200) {
      if (/disallow:\s*\/(?:admin|backup|private|internal)/i.test(robotsText.text)) {
        findings.push(
          makeFinding(
            'robots-sensitive-paths',
            'robots.txt exposes sensitive path hints',
            'low',
            'medium',
            'robots.txt disallows paths that look administrative or private.',
            'Do not rely on robots.txt to hide sensitive paths. Protect or remove unnecessary disclosures.',
            `${targetUrl.origin}/robots.txt`,
            ['https://www.rfc-editor.org/rfc/rfc9309'],
            SCORE_WEIGHTS.robots
          )
        );
      }
    }

    if (isHttps && htmlAnalysis && htmlAnalysis.insecureReferences.length > 0) {
      findings.push(
        makeFinding(
          'mixed-content-signal',
          'Mixed-content references were detected in the HTML response',
          'medium',
          'medium',
          `${htmlAnalysis.insecureReferences.length} resource reference(s) resolved to http://, for example ${htmlAnalysis.insecureReferences.slice(0, 3).join(', ')}.`,
          'Remove insecure asset references or upgrade them to HTTPS to avoid mixed-content exposure.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
          SCORE_WEIGHTS.mixedContent
        )
      );
    }

    if (webResult.success && headers.server) {
      findings.push(
        makeFinding(
          'server-disclosure',
          'Server technology is disclosed in response headers',
          'low',
          'high',
          `Server: ${headers.server}${headers['x-powered-by'] ? `; X-Powered-By: ${headers['x-powered-by']}` : ''}.`,
          'Remove or minimize server and framework version disclosure where practical to reduce passive fingerprinting.',
          webResult.finalUrl,
          ['https://owasp.org/www-community/attacks/Information_exposure_through_query_strings_in_url'],
          SCORE_WEIGHTS.serverDisclosure
        )
      );
    }

    const cacheControl = (headers['cache-control'] || '').toLowerCase();
    if (webResult.success && /private|no-store/.test(cacheControl) === false && /login|account|session|dashboard/i.test(webResult.finalUrl)) {
      findings.push(
        makeFinding(
          'sensitive-cache-policy',
          'Sensitive-looking page lacks an explicit private/no-store cache policy',
          'medium',
          'low',
          `Cache-Control: ${headers['cache-control'] || 'missing'} for ${webResult.finalUrl}.`,
          'Set an explicit cache policy for authenticated or user-specific responses, usually private or no-store.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Cache-Control'],
          SCORE_WEIGHTS.cacheControl
        )
      );
    }

    const resourceInventory = {
      origins: [] as string[],
      iframes: [] as string[],
      scripts: [] as string[],
      stylesheets: [] as string[],
      images: [] as string[],
      forms: [] as string[],
      sri: { covered: 0, eligible: 0 },
    };
    if (deep && htmlAnalysis) {
      // One parser feeds the inventory and the findings. A second, looser regex pass
      // previously disagreed with the inventory on srcset descriptors,
      // protocol-relative URLs, and link rel filtering.
      const externalOrigins = new Set(htmlAnalysis.origins);
      const iframeOrigins = htmlAnalysis.iframeOrigins;
      const thirdPartyScripts = htmlAnalysis.scripts;
      const inlineScripts = htmlAnalysis.inlineScripts;
      const insecureResources = htmlAnalysis.insecureReferences;
      const formsOverHttp = htmlAnalysis.insecureForms;
      const sourceMaps = htmlAnalysis.sourceMaps;
      if (externalOrigins.size > 0) {
        findings.push(makeFinding(
          'external-origin-inventory',
          'The page references external resource origins',
          'info', 'high',
          `${externalOrigins.size} external origin(s): ${[...externalOrigins].slice(0, 12).join(', ')}.`,
          'Review every external origin, remove unnecessary dependencies, and constrain the final set with CSP.',
          webResult.finalUrl, ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy'], 0
        ));
      }
      if (iframeOrigins.length > 0) {
        findings.push(makeFinding(
          'external-iframe', 'External iframe content is embedded', 'low', 'high',
          `External iframe origin(s): ${iframeOrigins.slice(0, 8).join(', ')}.`,
          'Review embedded content permissions and restrict frame-src/frame-ancestors deliberately.',
          webResult.finalUrl, ['https://developer.mozilla.org/docs/Web/HTML/Element/iframe'], 0
        ));
      }
      resourceInventory.origins = [...externalOrigins].slice(0, 40);
      resourceInventory.iframes = iframeOrigins.slice(0, 20);

      if (thirdPartyScripts.length > 0) {
        findings.push(makeFinding(
          'third-party-scripts',
          'Third-party scripts are loaded by the page',
          'low',
          'high',
          `${thirdPartyScripts.length} external script(s): ${thirdPartyScripts.slice(0, 5).join(', ')}.`,
          'Inventory and minimize third-party JavaScript. Use CSP and Subresource Integrity where compatible.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity'],
          0
        ));
      }
      if (inlineScripts > 0 && !headers['content-security-policy']?.includes("'unsafe-inline'")) {
        findings.push(makeFinding(
          'inline-script-signal',
          'Inline script blocks were detected',
          'low',
          'medium',
          `${inlineScripts} script block(s) were present in the retrieved HTML.`,
          'Prefer nonce/hash-based CSP controls and avoid unrestricted inline script execution.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src'],
          0
        ));
      }
      if (formsOverHttp.length > 0) {
        findings.push(makeFinding(
          'insecure-form-action',
          'A form submits data to an HTTP endpoint',
          'high',
          'high',
          `HTTP form action(s): ${formsOverHttp.slice(0, 3).join(', ')}.`,
          'Submit forms only to HTTPS endpoints on an explicitly trusted origin.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
          0
        ));
      }
      if (insecureResources.length > 0 && !findings.some((finding) => finding.id === 'mixed-content-signal')) {
        findings.push(makeFinding(
          'insecure-resource-signal',
          'Insecure HTTP resources were detected in the page',
          'medium',
          'high',
          `${insecureResources.length} HTTP resource reference(s): ${insecureResources.slice(0, 5).join(', ')}.`,
          'Upgrade resource URLs to HTTPS and ensure redirects do not silently downgrade content.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
          0
        ));
      }
      const unverifiedTags = Math.max(0, htmlAnalysis.sri.eligible - htmlAnalysis.sri.covered);
      resourceInventory.scripts = thirdPartyScripts.slice(0, 25);
      resourceInventory.stylesheets = htmlAnalysis.stylesheets.slice(0, 25);
      resourceInventory.images = htmlAnalysis.images.slice(0, 25);
      resourceInventory.forms = htmlAnalysis.forms.slice(0, 15);
      resourceInventory.sri = {
        covered: htmlAnalysis.sri.covered,
        eligible: htmlAnalysis.sri.eligible,
      };
      if (unverifiedTags > 0) {
        findings.push(makeFinding(
          'sri-missing',
          'External scripts or styles are loaded without Subresource Integrity',
          'low', 'medium',
          `${unverifiedTags} external <script>/<link> tag(s) had no integrity attribute.`,
          'Add integrity (and crossorigin) attributes to stable third-party assets where the provider supports it.',
          webResult.finalUrl, ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity'], 0
        ));
      }
      const generator = htmlAnalysis.generator;
      if (generator) {
        findings.push(makeFinding(
          'framework-disclosure',
          'Framework or generator metadata is exposed in HTML',
          'low', 'high',
          `meta generator: ${generator}`,
          'Remove generator metadata in production to reduce passive fingerprinting.',
          webResult.finalUrl, ['https://owasp.org/www-project-web-security-testing-guide/'], 0
        ));
      }
      if (sourceMaps.length > 0) {
        findings.push(makeFinding(
          'source-map-disclosure',
          'Source map references were exposed in the HTML',
          'low',
          'medium',
          `Source map signal: ${sourceMaps.join(', ')}.`,
          'Ensure production source maps do not expose secrets, internal paths, or proprietary source code.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Tools/Debugger/How_to/Use_a_source_map'],
          0
        ));
      }
    }

    if (deep && fileResults.sitemap.status === 200 && !/<(?:urlset|sitemapindex)\b/i.test(fileResults.sitemap.text)) {
      findings.push(makeFinding(
        'sitemap-invalid',
        'sitemap.xml was found but does not resemble a sitemap document',
        'low',
        'medium',
        'The response did not contain a urlset or sitemapindex root element.',
        'Return a valid XML sitemap or remove the stale endpoint.',
        `${targetUrl.origin}/sitemap.xml`,
        ['https://www.sitemaps.org/protocol.html'],
        0
      ));
    }

    if (deep) {
      const manifest = standardsResults.find((entry) => entry.key === 'manifest');
      if (manifest && manifest.status === 200) {
        let manifestOk = false;
        try {
          const parsed = JSON.parse(manifest.text) as { name?: unknown; icons?: unknown; start_url?: unknown };
          manifestOk = typeof parsed.name === 'string' || Array.isArray(parsed.icons);
        } catch {
          manifestOk = false;
        }
        if (!manifestOk) {
          findings.push(makeFinding(
            'manifest-invalid',
            'Web app manifest is not valid JSON for an installable app',
            'low',
            'medium',
            'manifest.webmanifest responded but did not parse into an object with name or icons.',
            'Serve a valid manifest with name, start_url, and icons, or remove the endpoint.',
            manifest.url,
            ['https://developer.mozilla.org/docs/Web/Manifest'],
            0
          ));
        }
      }

      for (const entry of standardsResults) {
        if (entry.status !== 200) continue;
        if (entry.key !== 'assetlinks' && entry.key !== 'appleAppSiteAssociation') continue;
        try {
          JSON.parse(entry.text);
        } catch {
          findings.push(makeFinding(
            'standards-file-invalid-json',
            `${entry.key} responded but is not valid JSON`,
            'low',
            'medium',
            `${entry.url} returned a non-JSON body.`,
            'Publish valid JSON for well-known statements, or remove the stale endpoint.',
            entry.url,
            ['https://www.rfc-editor.org/rfc/rfc8615'],
            0
          ));
        }
      }

      const sriGap = resourceInventory.sri.eligible - resourceInventory.sri.covered;
      if (sriGap > 0 && !findings.some((finding) => finding.id === 'sri-missing')) {
        findings.push(makeFinding(
          'sri-coverage-gap',
          'External assets are only partially covered by Subresource Integrity',
          'low',
          'medium',
          `${resourceInventory.sri.covered}/${resourceInventory.sri.eligible} eligible tag(s) carry integrity attributes.`,
          'Extend integrity coverage to versioned third-party assets, then keep hashes in sync on upgrade.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity'],
          0
        ));
      }
    }

    const maxScore = Object.values(SCORE_WEIGHTS).reduce((sum, value) => sum + value, 0);
    const deducted = findings.reduce((sum, finding) => sum + finding.weight, 0);
    const score = Math.max(0, Math.round((Math.max(0, maxScore - deducted) / maxScore) * 100));
    const grade = scoreToGrade(score);

    checks.push({
      name: 'URL Validation',
      status: dnsResult.success ? 'pass' : 'fail',
      message: dnsResult.success ? `Resolved publicly: ${dnsResult.addresses.slice(0, 2).join(', ')}` : 'Public DNS resolution failed',
      details: `Hostname: ${hostname}`,
    });
    checks.push({
      name: 'HTTPS Check',
      status: isHttps ? 'pass' : 'fail',
      message: isHttps ? 'HTTPS is used.' : 'HTTPS is not used.',
      details: targetUrl.toString(),
    });
    checks.push({
      name: 'SSL/TLS Certificate',
      status: tlsResult.success ? 'pass' : 'fail',
      message: tlsResult.success ? `${tlsResult.protocol} / ${tlsResult.cipher?.standardName || tlsResult.cipher?.name || 'cipher unavailable'}` : (tlsResult.error || tlsResult.authorizationError || 'TLS validation failed'),
      details: tlsResult.certificateChain?.join(' -> ') || 'No validated certificate chain',
    });
    checks.push({
      name: 'Content Security Policy (CSP)',
      status: !webResult.success ? 'error' : headers['content-security-policy'] ? 'pass' : 'warn',
      message: !webResult.success
        ? 'HTTP response was not retrievable, so CSP could not be evaluated.'
        : headers['content-security-policy'] ? 'CSP header detected.' : 'CSP header is missing.',
      details: headers['content-security-policy'] || 'No Content-Security-Policy header',
    });
    checks.push({
      name: 'HSTS Check',
      status: !isHttps ? 'warn' : !webResult.success ? 'error' : headers['strict-transport-security'] ? 'pass' : 'warn',
      message: !isHttps
        ? 'Target is not served over HTTPS, so HSTS is not applicable.'
        : !webResult.success
          ? 'HTTP response was not retrievable, so HSTS could not be evaluated.'
          : headers['strict-transport-security'] ? 'HSTS header detected.' : 'HSTS header is missing.',
      details: headers['strict-transport-security'] || 'No Strict-Transport-Security header',
    });
    checks.push({
      name: 'X-Frame-Options',
      status: !webResult.success
        ? 'error'
        : headers['x-frame-options'] || /frame-ancestors/i.test(headers['content-security-policy'] || '')
          ? 'pass'
          : 'fail',
      message: !webResult.success
        ? 'HTTP response was not retrievable, so framing protection could not be evaluated.'
        : headers['x-frame-options'] ? `Header active: ${headers['x-frame-options']}` : 'Header missing',
      details: 'frame-ancestors in CSP also satisfies this control.',
    });
    checks.push({
      name: 'X-Content-Type-Options',
      status: !webResult.success ? 'error' : headers['x-content-type-options'] ? 'pass' : 'warn',
      message: !webResult.success
        ? 'HTTP response was not retrievable, so nosniff could not be evaluated.'
        : headers['x-content-type-options'] ? 'nosniff is active.' : 'Header missing',
      details: headers['x-content-type-options'] || 'No X-Content-Type-Options header',
    });
    const referrerPolicyLeaks =
      referrerPolicy.length > 0 &&
      referrerPolicy.split(',').every((token) => leakyReferrerPolicies.has(token.trim()));
    checks.push({
      name: 'Referrer Policy',
      status: !webResult.success ? 'error' : !referrerPolicy ? 'warn' : referrerPolicyLeaks ? 'warn' : 'pass',
      message: !webResult.success
        ? 'HTTP response was not retrievable, so Referrer-Policy could not be evaluated.'
        : !referrerPolicy
          ? 'Header missing'
          : referrerPolicyLeaks
            ? `Policy leaks referrer data: ${headers['referrer-policy']}`
            : `Policy: ${headers['referrer-policy']}`,
      details: headers['referrer-policy'] || 'No Referrer-Policy header',
    });
    checks.push({
      name: 'CORS Policy Check',
      status: !webResult.success
        ? 'error'
        : corsOrigin === '*' && corsCreds === 'true' ? 'fail' : corsOrigin ? 'warn' : 'pass',
      message: !webResult.success
        ? 'HTTP response was not retrievable, so CORS headers could not be evaluated.'
        : corsOrigin ? `Access-Control-Allow-Origin: ${corsOrigin}` : 'No permissive CORS header detected.',
      details: corsCreds ? `Credentials: ${corsCreds}` : 'Credentials header absent',
    });
    checks.push({
      name: 'Cookie Security Check',
      status: !webResult.success ? 'error' : insecureCookies.length ? 'warn' : 'pass',
      message: !webResult.success
        ? 'HTTP response was not retrievable, so Set-Cookie flags could not be evaluated.'
        : insecureCookies.length ? `${insecureCookies.length} cookie(s) missing one or more flags.` : 'Observed cookies use Secure, HttpOnly, and SameSite or no cookies were set.',
      details: insecureCookies[0] || 'No insecure cookie observed in this request.',
    });
    checks.push({
      name: 'robots.txt presence',
      status: robotsText.status === 200 || securityText.status === 200 ? 'pass' : 'warn',
      message: `robots.txt: ${robotsText.status === 200 ? 'present' : 'missing'} | security.txt: ${securityText.status === 200 ? 'present' : 'missing'}`,
      details: 'Presence alone is not sufficient; contents were validated separately.',
    });

    if (deep) {
      const posture = dnsResult.posture;
      checks.push({
        name: 'DNS Mail Posture (SPF/DMARC)',
        status: !posture ? 'error' : posture.spf.length > 0 && posture.dmarc ? 'pass' : posture.spf.length > 0 ? 'warn' : 'fail',
        message: posture
          ? `SPF: ${posture.spf.length ? 'present' : 'missing'} | DMARC: ${posture.dmarc ? 'present' : 'missing'} | CAA: ${posture.caa.length ? 'present' : 'missing'}`
          : 'DNS posture could not be collected.',
        details: posture?.dmarc || posture?.spf.join(' | ') || 'No SPF or DMARC record observed.',
      });
      checks.push({
        name: 'TLS Certificate Details',
        status: !tlsResult.success ? 'error' : tlsResult.details && !tlsResult.details.hostnameCovered ? 'fail' : 'pass',
        message: tlsResult.details
          ? `${tlsResult.details.bits ?? 'n/a'}-bit key, signature ${tlsResult.details.signatureAlgorithm ?? 'unknown'}, ${tlsResult.details.daysRemaining ?? 'n/a'} day(s) remaining`
          : 'Certificate detail was not available.',
        details: tlsResult.details
          ? `SAN: ${tlsResult.details.subjectAltNames.join(', ') || 'none'} | OCSP stapled: ${tlsResult.details.ocspStapled ? 'yes' : 'no'}`
          : 'No certificate detail captured.',
      });
      checks.push({
        name: 'Resource Origin Inventory',
        status: resourceInventory.origins.length ? 'warn' : 'pass',
        message: resourceInventory.origins.length
          ? `${resourceInventory.origins.length} external origin(s) referenced.`
          : 'No external origins were referenced in the returned HTML.',
        details: resourceInventory.origins.slice(0, 8).join(', ') || 'No external origins observed.',
      });
      checks.push({
        name: 'Standards Files',
        status: standardsResults.some((entry) => entry.status === 200) ? 'pass' : 'warn',
        message: `${standardsResults.filter((entry) => entry.status === 200).length}/${standardsResults.length} optional standards file(s) present.`,
        details: standardsResults.map((entry) => `${entry.key}:${entry.status}`).join(' | '),
      });
    }

    const comparison = compareWithBaseline(score, findings, baseline, {
      hostname: hostname.toLowerCase(),
      scanDepth: deep ? 'deep' : 'standard',
    });
    const supportFiles = {
      robots: { status: robotsText.status, found: robotsText.status === 200 },
      securityTxt: { status: securityText.status, found: securityText.status === 200 },
      ...(deep
        ? {
            sitemap: { status: fileResults.sitemap.status, found: fileResults.sitemap.status === 200 },
            changePassword: {
              status: fileResults.changePassword.status,
              found: fileResults.changePassword.status === 200,
            },
          }
        : {}),
    };
    const snapshot: SnapshotInput = {
      headers,
      redirectChain: webResult.redirectChain,
      tls: {
        protocol: tlsResult.protocol || '',
        cipher: tlsResult.cipher?.name || tlsResult.cipher?.standardName || '',
        validTo: tlsResult.validTo || '',
      },
      resourceInventory,
      supportFiles,
    };

    return NextResponse.json({
      success: true,
      hostname,
      url: targetUrl.toString(),
      finalUrl: webResult.finalUrl,
      score,
      grade,
      checks,
      findings,
      scoring: {
        model: 'weighted-subtractive-v1',
        maxScore,
        documentedWeights: SCORE_WEIGHTS,
      },
      comparison,
      snapshotDiff: diffSnapshot(snapshot, baseline),
      redirectChain: webResult.redirectChain,
      tls: {
        protocol: tlsResult.protocol || '',
        cipher: tlsResult.cipher || null,
        certificateChain: tlsResult.certificateChain || [],
        issuer: tlsResult.issuer || '',
        subject: tlsResult.subject || '',
        validTo: tlsResult.validTo || '',
        details: tlsResult.details ?? null,
      },
      cookies: (webResult.setCookies || []).map((cookie) => ({ raw: cookie, ...cookieFlags(cookie) })),
      headers,
      dnsPosture: dnsResult.posture,
      resourceInventory,
      corsProbes,
      standardsFiles: summarizeStandardsFiles(standardsResults),
      supportFiles,
      scanDepth: deep ? 'deep' : 'standard',
      deepChecks: deep
        ? {
            thirdPartyScripts: resourceInventory.scripts,
            htmlBytes: webResult.body.length,
            sitemapValid:
              fileResults.sitemap.status !== 200 || /<(?:urlset|sitemapindex)\b/i.test(fileResults.sitemap.text),
          }
        : null,
      partial: !webResult.success || !dnsResult.success,
    });
  } catch (error) {
    return jsonError(error);
  }
}
