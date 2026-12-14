import { SHARE_DELETE_TOKEN_PATTERN, SHARE_ID_PATTERN } from '../security/share';

export interface AuditShareRevocation {
  id: string;
  deleteToken: string;
  expiresAt: string;
}

// One key per share keeps a write in one tab from replacing other tabs' links.
const STORAGE_PREFIX = 'cyberkit:audit-share-revocation:v1:';
const EMPTY_SHARES: readonly AuditShareRevocation[] = [];
const temporaryShares = new Map<string, AuditShareRevocation>();
const listeners = new Set<() => void>();
let snapshot: readonly AuditShareRevocation[] | undefined;

export function parseAuditShareRevocation(value: unknown): AuditShareRevocation | null {
  if (typeof value !== 'object' || value === null) return null;
  const { id, deleteToken, expiresAt } = value as Partial<AuditShareRevocation>;
  if (
    typeof id !== 'string' || !SHARE_ID_PATTERN.test(id) ||
    typeof deleteToken !== 'string' || !SHARE_DELETE_TOKEN_PATTERN.test(deleteToken) ||
    typeof expiresAt !== 'string' || !Number.isFinite(Date.parse(expiresAt))
  ) return null;
  return { id, deleteToken, expiresAt };
}

function readStoredShares(pruneExpired = false): AuditShareRevocation[] {
  const stored: AuditShareRevocation[] = [];
  try {
    const now = Date.now();
    for (const key of Object.keys(localStorage)) {
      if (!key.startsWith(STORAGE_PREFIX)) continue;
      try {
        const item = parseAuditShareRevocation(JSON.parse(localStorage.getItem(key) ?? 'null'));
        if (item && key === STORAGE_PREFIX + item.id && Date.parse(item.expiresAt) > now) {
          stored.push(item);
        } else if (pruneExpired) {
          localStorage.removeItem(key);
        }
      } catch {
        // A damaged entry should not hide other links.
      }
    }
  } catch {
    // The browser can disable storage altogether.
  }
  return stored;
}

function refresh() {
  snapshot = undefined;
  for (const listener of listeners) listener();
}

function onStorage(event: StorageEvent) {
  if (event.key === null || event.key.startsWith(STORAGE_PREFIX)) refresh();
}

export function subscribeAuditShares(listener: () => void) {
  if (listeners.size === 0) window.addEventListener('storage', onStorage);
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) {
      window.removeEventListener('storage', onStorage);
      snapshot = undefined;
    }
  };
}

export function getServerAuditSharesSnapshot() {
  return EMPTY_SHARES;
}

export function getAuditSharesSnapshot(): readonly AuditShareRevocation[] {
  if (snapshot) return snapshot;
  const shares = new Map(temporaryShares);
  for (const item of readStoredShares()) shares.set(item.id, item);
  const now = Date.now();
  snapshot = [...shares.values()]
    .filter((item) => Date.parse(item.expiresAt) > now)
    .sort((left, right) => Date.parse(right.expiresAt) - Date.parse(left.expiresAt));
  return snapshot;
}

export function rememberAuditShare({ id, deleteToken, expiresAt }: AuditShareRevocation): boolean {
  // Persist the right to revoke, without storing the report or its decryption key.
  const item = { id, deleteToken, expiresAt };
  let persisted = false;
  try {
    readStoredShares(true);
    localStorage.setItem(STORAGE_PREFIX + id, JSON.stringify(item));
    temporaryShares.delete(id);
    persisted = true;
  } catch {
    temporaryShares.set(id, item);
  }
  refresh();
  return persisted;
}

export function forgetAuditShare(id: string) {
  temporaryShares.delete(id);
  try {
    localStorage.removeItem(STORAGE_PREFIX + id);
  } catch {
    // Revocation may still succeed when the browser blocks local storage.
  }
  refresh();
}
