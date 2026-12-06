import type { Finding } from '@/lib/tools/types';

/**
 * Watchlist model shared by the browser and the scheduled re-audit route.
 *
 * A watch ID is a client-generated capability token. There are no accounts, so
 * the ID is the secret: it is never shown to other users and the server only
 * stores its hash. Losing it means losing access to that watchlist.
 */

export const WATCHLIST_FORMAT_VERSION = 1;
export const WATCH_ID_PATTERN = /^[A-Za-z0-9_-]{32,64}$/;
export const WATCHLIST_STORAGE_KEY = 'cyberkit-watch-id:v1';

export type WatchDepth = 'standard' | 'deep';
export type WatchRunStatus = 'never' | 'ok' | 'regression' | 'error';

export const WATCH_INTERVAL_PRESETS = [6, 12, 24, 72, 168] as const;

export interface WatchTarget {
  id: string;
  label: string;
  url: string;
  scanDepth: WatchDepth;
  intervalHours: number;
  enabled: boolean;
  createdAt: string;
  lastRunAt: string | null;
  nextRunAt: string | null;
  lastScore: number | null;
  lastGrade: string | null;
  lastStatus: WatchRunStatus;
  lastError: string | null;
  changeCount: number;
  consecutiveFailures: number;
}

export interface WatchFinding extends Finding {
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface WatchSnapshot {
  capturedAt: string;
  score: number;
  grade: string;
  hostname: string;
  scanDepth: WatchDepth;
  findings: WatchFinding[];
  findingIds: string[];
  headers: Record<string, string>;
  redirectChain: Array<{ url: string; status: number; location?: string }>;
  tls: { protocol: string; cipher: string; validTo: string };
  resourceOrigins: string[];
  supportFiles: Record<string, { status: number; found: boolean }>;
}

export type WatchAlertKind = 'new-critical' | 'new-high' | 'score-drop' | 'regression' | 'error';

export interface WatchAlert {
  id: string;
  targetId: string;
  targetUrl: string;
  targetLabel: string;
  createdAt: string;
  kind: WatchAlertKind;
  message: string;
  previousScore: number | null;
  currentScore: number | null;
  findings: Array<{ id: string; title: string; severity: string }>;
  acknowledged: boolean;
}

export interface WatchlistState {
  version: typeof WATCHLIST_FORMAT_VERSION;
  targets: WatchTarget[];
  snapshots: Record<string, WatchSnapshot[]>;
  alerts: WatchAlert[];
  updatedAt: string;
}

export const WATCH_LIMITS = {
  maxTargets: 20,
  snapshotsPerTarget: 20,
  maxAlerts: 100,
  minIntervalHours: 6,
  maxIntervalHours: 24 * 14,
} as const;

export function emptyWatchlistState(): WatchlistState {
  return {
    version: WATCHLIST_FORMAT_VERSION,
    targets: [],
    snapshots: {},
    alerts: [],
    // Epoch timestamp so a fresh browser always yields to an existing server copy on load.
    updatedAt: new Date(0).toISOString(),
  };
}

export function newestSnapshot(state: WatchlistState, targetId: string): WatchSnapshot | null {
  return state.snapshots[targetId]?.[0] ?? null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const VALID_RUN_STATUSES = new Set<WatchRunStatus>(['never', 'ok', 'regression', 'error']);
const VALID_ALERT_KINDS = new Set<WatchAlertKind>(['new-critical', 'new-high', 'score-drop', 'regression', 'error']);

function isIsoDate(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value));
}

function isHttpUrl(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > 2048) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function isWatchTarget(value: unknown): value is WatchTarget {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === 'string' &&
    value.id.length > 0 &&
    value.id.length <= 128 &&
    typeof value.label === 'string' &&
    value.label.length <= 200 &&
    isHttpUrl(value.url) &&
    (value.scanDepth === 'standard' || value.scanDepth === 'deep') &&
    typeof value.intervalHours === 'number' &&
    Number.isFinite(value.intervalHours) &&
    value.intervalHours >= WATCH_LIMITS.minIntervalHours &&
    value.intervalHours <= WATCH_LIMITS.maxIntervalHours &&
    typeof value.enabled === 'boolean' &&
    isIsoDate(value.createdAt) &&
    (value.lastRunAt === null || isIsoDate(value.lastRunAt)) &&
    (value.nextRunAt === null || isIsoDate(value.nextRunAt)) &&
    (value.lastScore === null || (typeof value.lastScore === 'number' && Number.isFinite(value.lastScore))) &&
    (value.lastGrade === null || typeof value.lastGrade === 'string') &&
    VALID_RUN_STATUSES.has(value.lastStatus as WatchRunStatus) &&
    (value.lastError === null || typeof value.lastError === 'string') &&
    typeof value.changeCount === 'number' &&
    Number.isFinite(value.changeCount) &&
    typeof value.consecutiveFailures === 'number' &&
    Number.isFinite(value.consecutiveFailures)
  );
}

export function isWatchAlert(value: unknown): value is WatchAlert {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === 'string' &&
    typeof value.targetId === 'string' &&
    typeof value.targetUrl === 'string' &&
    typeof value.targetLabel === 'string' &&
    isIsoDate(value.createdAt) &&
    VALID_ALERT_KINDS.has(value.kind as WatchAlertKind) &&
    typeof value.message === 'string' &&
    (value.previousScore === null || typeof value.previousScore === 'number') &&
    (value.currentScore === null || typeof value.currentScore === 'number') &&
    Array.isArray(value.findings) &&
    typeof value.acknowledged === 'boolean'
  );
}

export function isWatchlistState(value: unknown): value is WatchlistState {
  if (!isRecord(value)) return false;
  if (
    value.version !== WATCHLIST_FORMAT_VERSION ||
    !Array.isArray(value.targets) ||
    value.targets.length > WATCH_LIMITS.maxTargets ||
    !isRecord(value.snapshots) ||
    !Array.isArray(value.alerts) ||
    value.alerts.length > WATCH_LIMITS.maxAlerts ||
    !isIsoDate(value.updatedAt)
  ) {
    return false;
  }
  if (!value.targets.every(isWatchTarget)) return false;
  if (!value.alerts.every(isWatchAlert)) return false;
  for (const list of Object.values(value.snapshots)) {
    if (!Array.isArray(list) || list.length > WATCH_LIMITS.snapshotsPerTarget) return false;
  }
  return true;
}

export function watchIdFromStorage(): string {
  if (typeof window === 'undefined') return '';
  try {
    const existing = localStorage.getItem(WATCHLIST_STORAGE_KEY);
    if (existing && WATCH_ID_PATTERN.test(existing)) return existing;
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    let binary = '';
    bytes.forEach((byte) => {
      binary += String.fromCharCode(byte);
    });
    const id = btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    localStorage.setItem(WATCHLIST_STORAGE_KEY, id);
    return id;
  } catch {
    return '';
  }
}
