/**
 * "Last synced at" timestamp for Cloud Sync.
 *
 * Stored in `localStorage`, which is an external store, so it is read through
 * `useSyncExternalStore` instead of a `useState` initializer. The settings page
 * is prerendered with "Never", so reading storage during the first client render
 * would produce different markup than the HTML and React would discard the
 * hydration.
 */

const STORAGE_KEY = 'cyberkit:lastSyncedAt';

const listeners = new Set<() => void>();
let cached: string | null | undefined;
let listeningToStorage = false;

function readFromStorage(): string | null {
  if (typeof window === 'undefined') return null;
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

function emit() {
  for (const listener of listeners) listener();
}

function handleStorageEvent(event: StorageEvent) {
  if (event.key !== null && event.key !== STORAGE_KEY) return;
  cached = readFromStorage();
  emit();
}

export function subscribeLastSyncedAt(listener: () => void) {
  listeners.add(listener);
  if (!listeningToStorage && typeof window !== 'undefined') {
    window.addEventListener('storage', handleStorageEvent);
    listeningToStorage = true;
  }
  return () => {
    listeners.delete(listener);
    if (!listeners.size && listeningToStorage) {
      window.removeEventListener('storage', handleStorageEvent);
      listeningToStorage = false;
    }
  };
}

export function getLastSyncedAtSnapshot(): string | null {
  if (cached === undefined) cached = readFromStorage();
  return cached;
}

/** Hydration must match the prerendered "Never" state. */
export function getServerLastSyncedAtSnapshot(): string | null {
  return null;
}

/** Returns false when the value could only be kept in memory. */
export function writeLastSyncedAt(value: string): boolean {
  cached = value;
  let persisted = true;
  try {
    localStorage.setItem(STORAGE_KEY, value);
  } catch {
    persisted = false;
  }
  emit();
  return persisted;
}
