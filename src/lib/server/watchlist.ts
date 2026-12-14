import { createHash, randomUUID } from 'crypto';
import { kvGetJson, kvSetJson } from './kv';
import {
  emptyWatchlistState,
  isWatchlistState,
  isWatchTarget,
  WATCHLIST_FORMAT_VERSION,
  WATCH_LIMITS,
  type WatchAlert,
  type WatchSnapshot,
  type WatchTarget,
  type WatchlistState,
} from '@/lib/watchlist/types';

const STATE_PREFIX = 'cyberkit:watchlist:v1:state:';
const INDEX_KEY = 'cyberkit:watchlist:v1:index';
const MAX_INDEX_ENTRIES = 2_000;
/** Watchlists automatically expire after 90 days of inactivity. */
export const WATCHLIST_TTL_SECONDS = 90 * 86_400;

export function watchStorageKey(watchId: string) {
  return `${STATE_PREFIX}${createHash('sha256').update(watchId).digest('hex')}`;
}

export async function loadWatchlistIfPresent(watchId: string): Promise<WatchlistState | null> {
  const value = await kvGetJson<WatchlistState>(watchStorageKey(watchId));
  if (!value || !isWatchlistState(value)) return null;
  return normalizeState(value);
}

export async function loadWatchlist(watchId: string): Promise<WatchlistState> {
  return (await loadWatchlistIfPresent(watchId)) ?? emptyWatchlistState();
}

export async function saveWatchlist(watchId: string, state: WatchlistState): Promise<WatchlistState> {
  const normalized = normalizeState({ ...state, updatedAt: new Date().toISOString() });
  // A cleared watchlist must persist in Redis when configured, including on reconnect.
  await kvSetJson(watchStorageKey(watchId), normalized, WATCHLIST_TTL_SECONDS, {
    fallbackToMemory: normalized.targets.length > 0,
  });
  if (normalized.targets.length > 0) {
    await addToIndex(watchId);
  }
  return normalized;
}

function clampInterval(hours: number) {
  return Math.min(WATCH_LIMITS.maxIntervalHours, Math.max(WATCH_LIMITS.minIntervalHours, Math.round(hours)));
}

function normalizeState(state: WatchlistState): WatchlistState {
  const targets = state.targets
    .filter((target) => isWatchTarget(target))
    .slice(0, WATCH_LIMITS.maxTargets)
    .map((target) => {
      const intervalHours = clampInterval(target.intervalHours);
      // Enforce minimum interval on nextRunAt so a crafted timestamp cannot starve the cron worker.
      let nextRunAt = target.nextRunAt;
      if (target.lastRunAt && nextRunAt) {
        const earliestAllowed = Date.parse(target.lastRunAt) + intervalHours * 3_600_000;
        if (Date.parse(nextRunAt) < earliestAllowed) {
          nextRunAt = new Date(earliestAllowed).toISOString();
        }
      }
      return {
        ...target,
        label: target.label.slice(0, 120),
        intervalHours,
        nextRunAt,
      };
    });

  const validTargetIds = new Set(targets.map((target) => target.id));
  const snapshots: Record<string, WatchSnapshot[]> = {};
  for (const [targetId, list] of Object.entries(state.snapshots ?? {})) {
    if (!validTargetIds.has(targetId) || !Array.isArray(list)) continue;
    snapshots[targetId] = list.slice(0, WATCH_LIMITS.snapshotsPerTarget);
  }
  const alerts = (state.alerts ?? [])
    .filter((alert) => validTargetIds.has(alert.targetId))
    .slice(-WATCH_LIMITS.maxAlerts);

  return {
    version: WATCHLIST_FORMAT_VERSION,
    targets,
    snapshots,
    alerts,
    updatedAt: state.updatedAt || new Date().toISOString(),
  };
}

async function addToIndex(watchId: string) {
  const key = watchStorageKey(watchId);
  const index = (await kvGetJson<string[]>(INDEX_KEY)) ?? [];
  if (index.includes(key)) return;
  const next = [...index, key].slice(-MAX_INDEX_ENTRIES);
  await kvSetJson(INDEX_KEY, next, WATCHLIST_TTL_SECONDS);
}

/**
 * Returns the storage keys of every active watchlist that has targets.
 *
 * Values are SHA-256 hashes, never raw watch IDs, so the index cannot be used
 * to open someone else's watchlist.
 */
export async function listWatchStorageKeys(): Promise<string[]> {
  return (await kvGetJson<string[]>(INDEX_KEY)) ?? [];
}

export async function loadWatchlistByKey(key: string): Promise<WatchlistState> {
  const value = await kvGetJson<WatchlistState>(key);
  return value && isWatchlistState(value) ? normalizeState(value) : emptyWatchlistState();
}

export async function saveWatchlistByKey(key: string, state: WatchlistState): Promise<WatchlistState> {
  const normalized = normalizeState({ ...state, updatedAt: new Date().toISOString() });
  await kvSetJson(key, normalized, WATCHLIST_TTL_SECONDS);
  return normalized;
}

export function newTargetId() {
  return `t-${randomUUID()}`;
}

export function newSnapshotCapturedAt(now = Date.now()) {
  return new Date(now).toISOString();
}

export function dueForRun(target: WatchTarget, now = Date.now()) {
  if (!target.enabled) return false;
  if (!target.lastRunAt) return true;
  if (target.nextRunAt) return Date.parse(target.nextRunAt) <= now;
  const elapsedHours = (now - Date.parse(target.lastRunAt)) / 3_600_000;
  return elapsedHours >= target.intervalHours;
}

/**
 * Merge new alerts, dropping an identical alert that is still open.
 */
export function mergeAlerts(existing: WatchAlert[], incoming: WatchAlert[]): WatchAlert[] {
  const openIds = new Set(existing.filter((alert) => !alert.acknowledged).map((alert) => alert.id));
  const fresh = incoming.filter((alert) => !openIds.has(alert.id));
  return [...existing, ...fresh].slice(-WATCH_LIMITS.maxAlerts);
}
