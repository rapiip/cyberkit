import { timingSafeEqual } from 'crypto';
import { NextResponse } from 'next/server';
import {
  consumeRateLimit,
  errorResponse,
  jsonError,
  parseJsonBody,
  PublicTargetError,
  rateLimitResponse,
} from '@/lib/server/scanner';
import { runWebsiteAudit } from '@/lib/server/audit/run';
import {
  dueForRun,
  listWatchStorageKeys,
  loadWatchlistByKey,
  loadWatchlistIfPresent,
  mergeAlerts,
  saveWatchlist,
  saveWatchlistByKey,
} from '@/lib/server/watchlist';
import { alertsFromSnapshot, snapshotFromAuditResponse } from '@/lib/watchlist/utils';
import { WATCH_ID_PATTERN, WATCH_LIMITS, type WatchTarget, type WatchlistState } from '@/lib/watchlist/types';

/**
 * Scheduled re-audit.
 *
 * Invoked by the watchlist UI (authenticated via `x-watch-id` header) for an
 * immediate run, or by an authorized external cron (`Authorization: Bearer
 * <CRON_SECRET>`) to sweep watchlists that have due targets.
 *
 * Audits execute in-process via `runWebsiteAudit` so there is no HTTP loopback
 * call and no `request.url` Host-header origin SSRF surface.
 */

const MAX_RUNS_PER_INVOCATION = 3;
const AUDIT_TIMEOUT_MS = 30_000;

function cronSecret(): string {
  return (process.env.CRON_SECRET || process.env.CYBERKIT_CRON_SECRET || '').trim();
}

function isAuthorizedCronRequest(request: Request): 'authorized' | 'unconfigured' | 'unauthorized' {
  const expected = cronSecret();
  if (!expected) return 'unconfigured';
  const auth = request.headers.get('authorization') ?? '';
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (!match) return 'unauthorized';
  const expectedBuf = Buffer.from(expected, 'utf8');
  const suppliedBuf = Buffer.from(match[1].trim(), 'utf8');
  if (expectedBuf.length !== suppliedBuf.length) return 'unauthorized';
  return timingSafeEqual(expectedBuf, suppliedBuf) ? 'authorized' : 'unauthorized';
}

async function runTargetAuditInProcess(target: WatchTarget) {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('Scheduled audit timed out')), AUDIT_TIMEOUT_MS);
    timer.unref?.();
  });
  try {
    return await Promise.race([
      runWebsiteAudit({ url: target.url, scanDepth: target.scanDepth }),
      timeout,
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

function carryFirstSeen(
  snapshot: ReturnType<typeof snapshotFromAuditResponse>,
  previous: ReturnType<typeof snapshotFromAuditResponse> | undefined
) {
  if (!previous) return snapshot;
  const seen = new Map(previous.findings.map((finding) => [finding.id, finding.firstSeenAt]));
  return {
    ...snapshot,
    findings: snapshot.findings.map((finding) => ({
      ...finding,
      firstSeenAt: seen.get(finding.id) ?? finding.firstSeenAt,
    })),
  };
}

interface TargetPatch {
  lastRunAt: string;
  nextRunAt: string;
  lastStatus: WatchTarget['lastStatus'];
  lastError: string | null;
  lastScore?: number;
  lastGrade?: string;
  changeCount?: number;
  consecutiveFailures: number;
}

async function runOne(
  target: WatchTarget,
  previousSnapshot: ReturnType<typeof snapshotFromAuditResponse> | undefined
): Promise<{
  snapshot: ReturnType<typeof snapshotFromAuditResponse> | null;
  alerts: ReturnType<typeof alertsFromSnapshot>;
  targetPatch: TargetPatch;
}> {
  const capturedAt = new Date().toISOString();
  try {
    const payload = await runTargetAuditInProcess(target);
    const snapshot = carryFirstSeen(snapshotFromAuditResponse(capturedAt, payload), previousSnapshot);
    const alerts = previousSnapshot
      ? alertsFromSnapshot({
          targetId: target.id,
          targetLabel: target.label,
          targetUrl: target.url,
          previous: previousSnapshot,
          current: snapshot,
        })
      : [];
    const regression = alerts.some((alert) => alert.kind === 'new-critical' || alert.kind === 'new-high');
    return {
      snapshot,
      alerts,
      targetPatch: {
        lastRunAt: capturedAt,
        nextRunAt: new Date(Date.parse(capturedAt) + target.intervalHours * 3_600_000).toISOString(),
        lastScore: snapshot.score,
        lastGrade: snapshot.grade,
        lastStatus: regression ? 'regression' : ('ok' as const),
        lastError: null,
        changeCount: alerts.length,
        consecutiveFailures: 0,
      },
    };
  } catch (error) {
    const message = error instanceof PublicTargetError ? error.message : 'Re-audit failed';
    return {
      snapshot: null,
      alerts: [],
      targetPatch: {
        lastRunAt: capturedAt,
        nextRunAt: new Date(Date.parse(capturedAt) + target.intervalHours * 3_600_000).toISOString(),
        lastStatus: 'error' as const,
        lastError: message,
        consecutiveFailures: target.consecutiveFailures + 1,
      },
    };
  }
}

function applyOutcome(
  state: WatchlistState,
  targetId: string,
  outcome: Awaited<ReturnType<typeof runOne>>
): WatchlistState {
  const targets = state.targets.map((entry) =>
    entry.id === targetId ? ({ ...entry, ...outcome.targetPatch } as WatchTarget) : entry
  );
  const snapshots = { ...state.snapshots };
  if (outcome.snapshot) {
    snapshots[targetId] = [outcome.snapshot, ...(snapshots[targetId] ?? [])].slice(
      0,
      WATCH_LIMITS.snapshotsPerTarget
    );
  }
  const alerts = mergeAlerts(state.alerts, outcome.alerts);
  return { ...state, targets, snapshots, alerts };
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ targetId?: unknown; watchId?: unknown }>(request);
    const headerWatchId = (request.headers.get('x-watch-id') ?? '').trim();
    if (body.watchId !== undefined && !headerWatchId) {
      throw new PublicTargetError(
        'Send the watch ID in the x-watch-id header, never in the request body.',
        400,
        'WATCH_ID_HEADER_REQUIRED'
      );
    }

    if (headerWatchId) {
      if (!WATCH_ID_PATTERN.test(headerWatchId)) {
        throw new PublicTargetError('Watch ID is invalid.', 400, 'INVALID_WATCH_ID');
      }
      const rate = await consumeRateLimit(request, headerWatchId, {
        endpoint: 'watchlist-run',
        ipLimit: 10,
        targetLimit: 5,
        windowMs: 60_000,
      });
      if (rate.limited) return rateLimitResponse(rate.retryAfter);

      const initialState = await loadWatchlistIfPresent(headerWatchId);
      if (!initialState || initialState.targets.length === 0) {
        return NextResponse.json(
          { success: true, storage: 'watchlist', ran: 0, results: [], updatedAt: initialState?.updatedAt ?? null },
          { headers: { 'Cache-Control': 'private, no-store' } }
        );
      }

      const requestedTarget = typeof body.targetId === 'string' ? body.targetId : '';
      const targets = initialState.targets
        .filter((target) => (requestedTarget ? target.id === requestedTarget : dueForRun(target)))
        .slice(0, MAX_RUNS_PER_INVOCATION);

      const results: Array<Record<string, unknown>> = [];
      let ran = 0;
      let latestUpdatedAt = initialState.updatedAt;

      for (const target of targets) {
        const outcome = await runOne(target, initialState.snapshots[target.id]?.[0]);
        ran += 1;
        // Re-load right before saving to avoid clobbering concurrent user edits.
        const fresh = (await loadWatchlistIfPresent(headerWatchId)) ?? initialState;
        const merged = applyOutcome(fresh, target.id, outcome);
        const saved = await saveWatchlist(headerWatchId, merged);
        latestUpdatedAt = saved.updatedAt;
        results.push({
          targetId: target.id,
          status: outcome.targetPatch.lastStatus,
          score: outcome.snapshot?.score ?? null,
          alerts: outcome.alerts.length,
          error: outcome.targetPatch.lastError,
        });
      }

      return NextResponse.json(
        { success: true, storage: 'watchlist', ran, results, updatedAt: latestUpdatedAt },
        { headers: { 'Cache-Control': 'private, no-store' } }
      );
    }

    // Anonymous global cron sweep requires an explicit server-side CRON_SECRET.
    const authStatus = isAuthorizedCronRequest(request);
    if (authStatus === 'unconfigured') {
      return errorResponse(
        'Scheduled cron sweeps require CRON_SECRET to be configured on this deployment.',
        503,
        'CRON_NOT_CONFIGURED'
      );
    }
    if (authStatus === 'unauthorized') {
      return errorResponse('Unauthorized scheduled sweep request.', 401, 'CRON_UNAUTHORIZED');
    }

    const rate = await consumeRateLimit(request, 'watchlist-cron', {
      endpoint: 'watchlist-run',
      ipLimit: 10,
      targetLimit: 5,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const keys = await listWatchStorageKeys();
    const results: Array<Record<string, unknown>> = [];
    let ran = 0;

    for (const key of keys) {
      if (ran >= MAX_RUNS_PER_INVOCATION) break;
      const state = await loadWatchlistByKey(key);
      const dueTargets = state.targets.filter((target) => dueForRun(target));
      if (!dueTargets.length) continue;
      const target = dueTargets[0];
      const outcome = await runOne(target, state.snapshots[target.id]?.[0]);
      ran += 1;
      const fresh = await loadWatchlistByKey(key);
      const merged = applyOutcome(fresh, target.id, outcome);
      await saveWatchlistByKey(key, merged);
      results.push({
        status: outcome.targetPatch.lastStatus,
        score: outcome.snapshot?.score ?? null,
      });
    }

    return NextResponse.json(
      { success: true, storage: 'scheduled', ran, results },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}
