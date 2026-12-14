import { redisCommand, redisConfig } from './redis';

/**
 * Small key/value facade over the Upstash Redis REST API with a bounded
 * in-memory fallback.
 *
 * Cloud Sync talks to Upstash directly for its compare-and-swap script.
 * The Watchlist and encrypted share links need plain get/set/delete with TTLs,
 * so they share this helper.
 *
 * When Redis is configured, writes go strictly to Redis (avoiding unbounded
 * process-local memory duplication) and only fall back to the bounded LRU
 * memory store when Redis is unconfigured or unreachable.
 */

interface MemoryEntry {
  value: string;
  expiresAt: number | null;
}

const MEMORY_MAX_KEYS = 5_000;

type KvGlobal = typeof globalThis & {
  __cyberkitKvStore?: Map<string, MemoryEntry>;
};

const globalStore = globalThis as KvGlobal;

function memoryStore() {
  if (!globalStore.__cyberkitKvStore) globalStore.__cyberkitKvStore = new Map();
  return globalStore.__cyberkitKvStore;
}

export function resetKvMemoryStore() {
  memoryStore().clear();
}

export function kvBackend(): 'redis' | 'memory' {
  return redisConfig() ? 'redis' : 'memory';
}

function pruneMemory(store: Map<string, MemoryEntry>) {
  if (store.size < MEMORY_MAX_KEYS) return;
  const now = Date.now();
  // Pass 1: drop expired entries first.
  for (const [key, entry] of store) {
    if (entry.expiresAt !== null && entry.expiresAt <= now) {
      store.delete(key);
      if (store.size < MEMORY_MAX_KEYS) return;
    }
  }
  // Pass 2: if still at capacity (e.g. non-expiring or long-TTL entries),
  // evict least-recently-used keys so memory stays strictly bounded.
  for (const key of store.keys()) {
    store.delete(key);
    if (store.size < MEMORY_MAX_KEYS) return;
  }
}

function memoryRead(key: string): string | null {
  const store = memoryStore();
  const entry = store.get(key);
  if (!entry) return null;
  if (entry.expiresAt !== null && entry.expiresAt <= Date.now()) {
    store.delete(key);
    return null;
  }
  // Refresh LRU recency.
  store.delete(key);
  store.set(key, entry);
  return entry.value;
}

function memoryWrite(key: string, value: string, ttlSeconds?: number) {
  const store = memoryStore();
  store.delete(key);
  pruneMemory(store);
  store.set(key, {
    value,
    expiresAt: ttlSeconds === undefined ? null : Date.now() + Math.max(1, Math.round(ttlSeconds)) * 1000,
  });
}

export async function kvGet(key: string): Promise<string | null> {
  if (redisConfig()) {
    try {
      const value = await redisCommand<string | null>(['GET', key]);
      return typeof value === 'string' ? value : null;
    } catch {
      // Fall through to the process-local copy if Redis is temporarily unreachable.
    }
  }
  return memoryRead(key);
}

interface KvWriteOptions {
  fallbackToMemory?: boolean;
}

export async function kvSet(
  key: string,
  value: string,
  ttlSeconds?: number,
  { fallbackToMemory = true }: KvWriteOptions = {},
): Promise<void> {
  if (redisConfig()) {
    try {
      const command =
        ttlSeconds === undefined
          ? ['SET', key, value]
          : ['SET', key, value, 'EX', Math.max(1, Math.round(ttlSeconds))];
      const result = await redisCommand<string>(command);
      if (result !== 'OK') throw new Error('Redis did not confirm the write.');
      memoryStore().delete(key);
      return;
    } catch (error) {
      if (!fallbackToMemory) throw error;
    }
  }
  memoryWrite(key, value, ttlSeconds);
}

export async function kvDel(key: string): Promise<void> {
  if (redisConfig()) {
    const result = await redisCommand<number>(['DEL', key]);
    if (typeof result !== 'number') throw new Error('Redis did not confirm the deletion.');
  }
  memoryStore().delete(key);
}

export async function kvGetJson<T>(key: string): Promise<T | null> {
  const value = await kvGet(key);
  if (!value) return null;
  try {
    return JSON.parse(value) as T;
  } catch {
    return null;
  }
}

export async function kvSetJson(key: string, value: unknown, ttlSeconds?: number, options?: KvWriteOptions): Promise<void> {
  await kvSet(key, JSON.stringify(value), ttlSeconds, options);
}
