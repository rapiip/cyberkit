import type { Finding } from '@/lib/tools/types';
import type { WatchSnapshot, WatchAlert, WatchFinding } from './types';

/**
 * Build a watch snapshot from the `/api/audit` response.
 *
 * The scheduled route and the interactive UI both use this mapper so the same
 * snapshot shape, and therefore the same alert logic, applies everywhere.
 */
export function snapshotFromAuditResponse(
  capturedAt: string,
  response: {
    score?: number;
    grade?: string;
    hostname?: string;
    scanDepth?: 'standard' | 'deep';
    findings?: Array<Finding>;
    headers?: Record<string, string>;
    redirectChain?: Array<{ url: string; status: number; location?: string }>;
    tls?: { protocol?: string; cipher?: string | { name?: string; standardName?: string } | null; validTo?: string } | null;
    resourceInventory?: { origins?: string[] } | null;
    supportFiles?: Record<string, { status: number; found?: boolean }> | null;
  }
): WatchSnapshot {
  const captured = capturedAt;
  const findings: WatchFinding[] = (response.findings ?? []).map((finding) => ({
    ...finding,
    firstSeenAt: captured,
    lastSeenAt: captured,
  }));
  const cipher =
    typeof response.tls?.cipher === 'string'
      ? response.tls.cipher
      : response.tls?.cipher?.name ?? response.tls?.cipher?.standardName ?? '';

  return {
    capturedAt: captured,
    score: response.score ?? 0,
    grade: response.grade ?? 'F',
    hostname: response.hostname ?? '',
    scanDepth: response.scanDepth ?? 'standard',
    findings,
    findingIds: findings.map((finding) => finding.id),
    headers: response.headers ?? {},
    redirectChain: response.redirectChain ?? [],
    tls: {
      protocol: response.tls?.protocol ?? '',
      cipher,
      validTo: response.tls?.validTo ?? '',
    },
    resourceOrigins: response.resourceInventory?.origins ?? [],
    supportFiles: Object.fromEntries(
      Object.entries(response.supportFiles ?? {}).map(([key, value]) => [
        key,
        { status: value.status, found: value.found === true },
      ])
    ),
  };
}

/** Findings present now that the previous snapshot did not contain. */
export function newFindings(snapshot: WatchSnapshot, previous: WatchSnapshot | undefined): WatchFinding[] {
  if (!previous) return snapshot.findings.filter(
    (finding) => finding.severity === 'critical' || finding.severity === 'high'
  );
  const previousIds = new Set(previous.findingIds);
  return snapshot.findings.filter((finding) => !previousIds.has(finding.id));
}

export interface AlertInput {
  targetId: string;
  targetLabel: string;
  targetUrl: string;
  previous?: WatchSnapshot;
  current: WatchSnapshot;
}

function hash(value: string) {
  let h = 0;
  for (let index = 0; index < value.length; index += 1) {
    h = (h * 31 + value.charCodeAt(index)) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

function findingRefs(findings: WatchFinding[]) {
  return findings.map((finding) => ({
    id: finding.id,
    title: finding.title,
    severity: finding.severity,
  }));
}

/**
 * Derive alerts from a new snapshot. One alert per kind avoids a burst of near
 * duplicates when a single audit introduces several findings of the same tier.
 */
export function alertsFromSnapshot(input: AlertInput): WatchAlert[] {
  const { targetId, targetLabel, targetUrl, previous, current } = input;
  const rows: WatchAlert[] = [];
  const introduced = newFindings(current, previous);
  const critical = introduced.filter((finding) => finding.severity === 'critical');
  const high = introduced.filter((finding) => finding.severity === 'high');

  if (critical.length > 0) {
    rows.push({
      id: `ak_${hash(`${targetId}:critical:${critical.map((finding) => finding.id).sort().join(',')}`)}`,
      targetId,
      targetUrl,
      targetLabel,
      createdAt: current.capturedAt,
      kind: 'new-critical',
      message: previous
        ? `${critical.length} new critical finding(s) introduced since the previous audit.`
        : `${critical.length} critical finding(s) observed on baseline audit.`,
      previousScore: previous?.score ?? null,
      currentScore: current.score,
      findings: findingRefs(critical),
      acknowledged: false,
    });
  }

  if (high.length > 0) {
    rows.push({
      id: `ak_${hash(`${targetId}:high:${high.map((finding) => finding.id).sort().join(',')}`)}`,
      targetId,
      targetUrl,
      targetLabel,
      createdAt: current.capturedAt,
      kind: 'new-high',
      message: previous
        ? `${high.length} new high finding(s) introduced since the previous audit.`
        : `${high.length} high finding(s) observed on baseline audit.`,
      previousScore: previous?.score ?? null,
      currentScore: current.score,
      findings: findingRefs(high),
      acknowledged: false,
    });
  }

  if (previous && current.score <= previous.score - 5) {
    rows.push({
      id: `ak_${hash(`${targetId}:score:${previous.score}:${current.score}:${current.findingIds.join(',')}`)}`,
      targetId,
      targetUrl,
      targetLabel,
      createdAt: current.capturedAt,
      kind: 'score-drop',
      message: `Score dropped by ${previous.score - current.score} points (${previous.score} to ${current.score}).`,
      previousScore: previous.score,
      currentScore: current.score,
      findings: findingRefs(introduced.filter((finding) => ['critical', 'high'].includes(finding.severity))),
      acknowledged: false,
    });
  }

  return rows;
}
