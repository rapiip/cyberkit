import { create } from 'zustand';
import {
  emptyWatchlistState,
  isWatchlistState,
  WATCH_LIMITS,
  watchIdFromStorage,
  type WatchAlert,
  type WatchDepth,
  type WatchSnapshot,
  type WatchTarget,
  type WatchlistState,
} from './types';

const STATE_STORAGE_KEY = 'cyberkit-watchlist-state:v1';

interface AddTargetInput {
  url: string;
  label?: string;
  scanDepth?: WatchDepth;
  intervalHours?: number;
}

interface WatchlistStore {
  state: WatchlistState;
  watchId: string;
  loaded: boolean;
  syncing: boolean;
  runningTargetId: string | null;
  syncError: string | null;
  load: () => Promise<void>;
  addTarget: (input: AddTargetInput) => WatchTarget | null;
  addTargets: (inputs: AddTargetInput[]) => WatchTarget[];
  removeTarget: (targetId: string) => void;
  updateTarget: (targetId: string, patch: Partial<WatchTarget>) => void;
  acknowledgeAlert: (alertId: string) => void;
  clearAlerts: () => void;
  clearAllLocal: () => void;
  runTarget: (targetId: string) => Promise<string | null>;
  runDue: () => Promise<string | null>;
  syncNow: () => Promise<void>;
}

function readLocal(): WatchlistState {
  if (typeof window === 'undefined') return emptyWatchlistState();
  try {
    const raw = localStorage.getItem(STATE_STORAGE_KEY);
    if (!raw) return emptyWatchlistState();
    const parsed = JSON.parse(raw) as unknown;
    return isWatchlistState(parsed) ? parsed : emptyWatchlistState();
  } catch {
    return emptyWatchlistState();
  }
}

function writeLocal(state: WatchlistState) {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(STATE_STORAGE_KEY, JSON.stringify(state));
  } catch {
    // Private mode or quota; in-memory state still works.
  }
}

function normalizeUrl(url: string) {
  const trimmed = url.trim();
  if (!trimmed) return '';
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    parsed.hash = '';
    return parsed.toString();
  } catch {
    return '';
  }
}

async function pushState(watchId: string, state: WatchlistState) {
  if (!watchId) return;
  const response = await fetch('/api/watchlist', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'x-watch-id': watchId },
    body: JSON.stringify({ state }),
  });
  if (!response.ok) {
    let message = `Sync failed (HTTP ${response.status})`;
    try {
      const payload = (await response.json()) as { message?: string };
      if (payload.message) message = payload.message;
    } catch {
      // Ignore parse failure on error responses.
    }
    throw new Error(message);
  }
}

async function pullState(watchId: string): Promise<WatchlistState | null> {
  const response = await fetch('/api/watchlist', {
    headers: { 'x-watch-id': watchId },
    cache: 'no-store',
  });
  if (!response.ok) return null;
  const payload = (await response.json()) as { state?: WatchlistState };
  return payload.state && isWatchlistState(payload.state) ? payload.state : null;
}

function buildTarget(input: AddTargetInput, existingUrls: Set<string>, now: string): WatchTarget | null {
  const url = normalizeUrl(input.url);
  if (!url || existingUrls.has(url)) return null;
  let hostname = url;
  try {
    hostname = new URL(url).hostname;
  } catch {
    return null;
  }
  const intervalHours = Math.min(
    WATCH_LIMITS.maxIntervalHours,
    Math.max(WATCH_LIMITS.minIntervalHours, Math.round(input.intervalHours ?? 24))
  );
  existingUrls.add(url);
  return {
    id: `t-${crypto.randomUUID()}`,
    label: (input.label?.trim() || hostname).slice(0, 120),
    url,
    scanDepth: input.scanDepth === 'deep' ? 'deep' : 'standard',
    intervalHours,
    enabled: true,
    createdAt: now,
    lastRunAt: null,
    nextRunAt: now,
    lastScore: null,
    lastGrade: null,
    lastStatus: 'never',
    lastError: null,
    changeCount: 0,
    consecutiveFailures: 0,
  };
}

export const useWatchlistStore = create<WatchlistStore>((set, get) => ({
  state: emptyWatchlistState(),
  watchId: '',
  loaded: false,
  syncing: false,
  runningTargetId: null,
  syncError: null,
  load: async () => {
    const local = readLocal();
    const watchId = watchIdFromStorage();
    set({ state: local, watchId, loaded: true });
    if (!watchId) return;
    try {
      const server = await pullState(watchId);
      if (!server) return;
      if (Date.parse(server.updatedAt) > Date.parse(local.updatedAt)) {
        writeLocal(server);
        set({ state: server });
      }
    } catch {
      // Offline: the local copy remains authoritative.
    }
  },
  addTarget: (input) => {
    const added = get().addTargets([input]);
    return added[0] ?? null;
  },
  addTargets: (inputs) => {
    const current = get().state;
    const remaining = Math.max(0, WATCH_LIMITS.maxTargets - current.targets.length);
    if (remaining === 0 || inputs.length === 0) return [];
    const existingUrls = new Set(current.targets.map((target) => target.url));
    const now = new Date().toISOString();
    const created: WatchTarget[] = [];
    for (const input of inputs) {
      if (created.length >= remaining) break;
      const target = buildTarget(input, existingUrls, now);
      if (target) created.push(target);
    }
    if (created.length === 0) return [];
    const state: WatchlistState = {
      ...current,
      targets: [...current.targets, ...created],
      updatedAt: now,
    };
    set({ state });
    writeLocal(state);
    void pushState(get().watchId, state).catch((error) => {
      set({ syncError: error instanceof Error ? error.message : 'Sync failed.' });
    });
    return created;
  },
  removeTarget: (targetId) => {
    const current = get().state;
    const snapshots = { ...current.snapshots };
    delete snapshots[targetId];
    const state: WatchlistState = {
      ...current,
      targets: current.targets.filter((target) => target.id !== targetId),
      snapshots,
      alerts: current.alerts.filter((alert) => alert.targetId !== targetId),
      updatedAt: new Date().toISOString(),
    };
    set({ state });
    writeLocal(state);
    void pushState(get().watchId, state).catch((error) => {
      set({ syncError: error instanceof Error ? error.message : 'Sync failed.' });
    });
  },
  updateTarget: (targetId, patch) => {
    const current = get().state;
    const state: WatchlistState = {
      ...current,
      targets: current.targets.map((target) => (target.id === targetId ? { ...target, ...patch } : target)),
      updatedAt: new Date().toISOString(),
    };
    set({ state });
    writeLocal(state);
    void pushState(get().watchId, state).catch((error) => {
      set({ syncError: error instanceof Error ? error.message : 'Sync failed.' });
    });
  },
  acknowledgeAlert: (alertId) => {
    const current = get().state;
    const state: WatchlistState = {
      ...current,
      alerts: current.alerts.map((alert) => (alert.id === alertId ? { ...alert, acknowledged: true } : alert)),
      updatedAt: new Date().toISOString(),
    };
    set({ state });
    writeLocal(state);
    void pushState(get().watchId, state).catch((error) => {
      set({ syncError: error instanceof Error ? error.message : 'Sync failed.' });
    });
  },
  clearAlerts: () => {
    const current = get().state;
    const state: WatchlistState = {
      ...current,
      alerts: [],
      targets: current.targets.map((target) => ({ ...target, changeCount: 0 })),
      updatedAt: new Date().toISOString(),
    };
    set({ state });
    writeLocal(state);
    void pushState(get().watchId, state).catch((error) => {
      set({ syncError: error instanceof Error ? error.message : 'Sync failed.' });
    });
  },
  clearAllLocal: () => {
    const empty = emptyWatchlistState();
    set({ state: empty, syncError: null });
    if (typeof window !== 'undefined') {
      try {
        localStorage.removeItem(STATE_STORAGE_KEY);
      } catch {
        // Nothing to clear.
      }
    }
  },
  runTarget: async (targetId) => {
    const { watchId, state } = get();
    if (!watchId) return 'Watch ID is unavailable in this browser.';
    set({ runningTargetId: targetId, syncError: null });
    try {
      const response = await fetch('/api/watchlist/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-watch-id': watchId },
        body: JSON.stringify({ targetId }),
      });
      const payload = (await response.json()) as {
        success?: boolean;
        message?: string;
        results?: Array<{ status?: string; error?: string | null; targetId?: string }>;
      };
      if (!response.ok || !payload.success) {
        throw new Error(payload.message || 'Re-audit request failed.');
      }
      const result = payload.results?.find((entry) => entry.targetId === targetId);
      const next = await pullState(watchId);
      if (next) {
        writeLocal(next);
        set({ state: next });
      }
      if (result?.status === 'error') return result.error || 'Re-audit failed.';
      return null;
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Re-audit failed.';
      set({ syncError: message, state });
      return message;
    } finally {
      set({ runningTargetId: null });
    }
  },
  runDue: async () => {
    const { watchId } = get();
    if (!watchId) return 'Watch ID is unavailable in this browser.';
    set({ syncing: true, syncError: null });
    try {
      const response = await fetch('/api/watchlist/run', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-watch-id': watchId },
        body: JSON.stringify({}),
      });
      const payload = (await response.json()) as { success?: boolean; message?: string; ran?: number };
      if (!response.ok || !payload.success) {
        throw new Error(payload.message || 'Scheduled run failed.');
      }
      const next = await pullState(watchId);
      if (next) {
        writeLocal(next);
        set({ state: next });
      }
      return payload.ran ? null : 'No targets are due yet.';
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Scheduled run failed.';
      set({ syncError: message });
      return message;
    } finally {
      set({ syncing: false });
    }
  },
  syncNow: async () => {
    const { watchId, state } = get();
    if (!watchId) return;
    set({ syncing: true, syncError: null });
    try {
      await pushState(watchId, state);
    } catch (error) {
      set({ syncError: error instanceof Error ? error.message : 'Sync failed.' });
    } finally {
      set({ syncing: false });
    }
  },
}));

export function activeAlerts(state: WatchlistState): WatchAlert[] {
  return state.alerts.filter((alert) => !alert.acknowledged);
}

export function latestSnapshots(state: WatchlistState): Record<string, WatchSnapshot> {
  return Object.fromEntries(
    Object.entries(state.snapshots)
      .map(([targetId, list]) => [targetId, list[0]])
      .filter((entry): entry is [string, WatchSnapshot] => Boolean(entry[1]))
  );
}
