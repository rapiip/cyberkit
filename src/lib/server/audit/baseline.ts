import type { Finding } from '@/lib/tools/types';
import { parseCsp } from './headers';

export interface AuditFinding extends Finding {
  weight: number;
}

export interface BaselineTls {
  protocol?: string;
  cipher?: string | { name?: string; standardName?: string } | null;
  validTo?: string;
}

export interface BaselineInput {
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

export interface SnapshotInput {
  headers: Record<string, string>;
  redirectChain: Array<{ url: string; status: number; location?: string }>;
  tls: { protocol: string; cipher: string; validTo: string };
  resourceInventory: { origins: string[] };
  supportFiles: Record<string, { status: number; found: boolean }>;
}

export interface BaselineContext {
  hostname: string;
  scanDepth: 'standard' | 'deep';
}

const BASELINE_LIMITS = {
  findings: 500,
  headers: 200,
  origins: 200,
  redirects: 20,
  idLength: 160,
} as const;

const FINDING_SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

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

export function sanitizeBaseline(value: unknown): BaselineInput | undefined {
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
      const safeKey = key.toLowerCase().slice(0, 128);
      if (FORBIDDEN_KEYS.has(safeKey)) continue;
      const stringValue =
        typeof headerValue === 'string'
          ? headerValue
          : typeof headerValue === 'number'
            ? String(headerValue)
            : null;
      if (stringValue === null) continue;
      headers[safeKey] = stringValue.slice(0, 4096);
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
        return [
          {
            url: hopUrl ?? '',
            status: status === undefined ? undefined : Math.trunc(status),
            location: limitedString(hop.location, 2048),
          },
        ];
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
      const safeKey = key.slice(0, 64);
      if (FORBIDDEN_KEYS.has(safeKey)) continue;
      const fileRecord = asRecord(entry);
      if (!fileRecord) continue;
      const status = finiteNumber(fileRecord.status);
      files[safeKey] = {
        status: status === undefined ? 0 : Math.trunc(status),
        found: fileRecord.found === true,
      };
      stored += 1;
    }
    baseline.supportFiles = files;
  }

  return Object.keys(baseline).length > 0 ? baseline : undefined;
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

export function diffSnapshot(snapshot: SnapshotInput, baseline?: BaselineInput) {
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

export function compareWithBaseline(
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
