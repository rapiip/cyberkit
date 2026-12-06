import { create } from 'zustand';
import type { Finding } from '@/lib/tools/types';

/**
 * Finding triage.
 *
 * A finding used to exist only inside a generated report string, so the same
 * issue reappeared as "new" on every audit and there was nowhere to record that
 * it had been accepted or fixed. A triage record is keyed by a deterministic
 * fingerprint of the finding identity plus its target, which makes the state
 * survive re-runs, reloads, and a different browser tab.
 *
 * Records stay in local storage on purpose: they contain analyst judgement
 * (owner names, notes) and the audit itself is local-first.
 */

export type TriageStatus = 'open' | 'accepted-risk' | 'false-positive' | 'fixed';

export const TRIAGE_STATUSES: TriageStatus[] = ['open', 'accepted-risk', 'false-positive', 'fixed'];

export interface TriageRecord {
  fingerprint: string;
  status: TriageStatus;
  note: string;
  owner: string;
  target: string;
  findingId: string;
  title: string;
  updatedAt: string;
}

export const TRIAGE_STORAGE_KEY = 'cyberkit-triage:v1';
const MAX_TRIAGE_RECORDS = 2_000;

/**
 * cyrb53: fast, stable 53-bit string hash.
 *
 * A cryptographic hash would need an async WebCrypto call and a fingerprint is
 * only used to correlate the same finding across runs, so a synchronous
 * non-cryptographic hash is the right tool. Two seeds double the width and make
 * accidental collisions negligible at the size of a report.
 */
function cyrb53(value: string, seed = 0) {
  let h1 = 0xdeadbeef ^ seed;
  let h2 = 0x41c6ce57 ^ seed;
  for (let index = 0; index < value.length; index += 1) {
    const ch = value.charCodeAt(index);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
}

export interface FingerprintInput {
  target?: string;
  finding: Pick<Finding, 'id' | 'title' | 'source'>;
}

export function fingerprintFinding({ target, finding }: FingerprintInput): string {
  return `ckf_${cyrb53(
    `${target ?? ''}\u0000${finding.source}\u0000${finding.id}\u0000${finding.title}`.toLowerCase()
  )}`;
}

export function fingerprintRows<T extends Finding>(
  rows: Array<T & { target?: string }>
): Array<T & { fingerprint: string }> {
  return rows.map((row) => ({
    ...row,
    fingerprint: fingerprintFinding({ target: row.target, finding: row }),
  }));
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isTriageRecord(value: unknown): value is TriageRecord {
  if (!isRecord(value)) return false;
  return (
    typeof value.fingerprint === 'string' &&
    value.fingerprint.startsWith('ckf_') &&
    TRIAGE_STATUSES.includes(value.status as TriageStatus) &&
    typeof value.note === 'string' &&
    typeof value.owner === 'string' &&
    typeof value.target === 'string' &&
    typeof value.findingId === 'string' &&
    typeof value.title === 'string' &&
    typeof value.updatedAt === 'string' &&
    !Number.isNaN(Date.parse(value.updatedAt))
  );
}

function readRecords(): Record<string, TriageRecord> {
  if (typeof window === 'undefined') return {};
  try {
    const raw = localStorage.getItem(TRIAGE_STORAGE_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!isRecord(parsed)) return {};
    const records: Record<string, TriageRecord> = {};
    for (const [key, value] of Object.entries(parsed)) {
      if (isTriageRecord(value)) records[key] = value;
    }
    return records;
  } catch {
    return {};
  }
}

function trimRecords(records: Record<string, TriageRecord>): Record<string, TriageRecord> {
  const entries = Object.entries(records);
  if (entries.length <= MAX_TRIAGE_RECORDS) return records;
  const trimmed = entries
    .sort((left, right) => right[1].updatedAt.localeCompare(left[1].updatedAt))
    .slice(0, MAX_TRIAGE_RECORDS);
  return Object.fromEntries(trimmed);
}

function writeRecords(records: Record<string, TriageRecord>) {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(TRIAGE_STORAGE_KEY, JSON.stringify(trimRecords(records)));
  } catch {
    // Storage can be unavailable in private mode; in-memory state still works.
  }
}

let crossTabListenerRegistered = false;

interface TriageStore {
  records: Record<string, TriageRecord>;
  loaded: boolean;
  loadFromStorage: () => void;
  setStatus: (input: FingerprintInput, status: TriageStatus) => void;
  setNote: (input: FingerprintInput, note: string) => void;
  setOwner: (input: FingerprintInput, owner: string) => void;
  clearRecord: (fingerprint: string) => void;
  clearAll: () => void;
}

export const useTriageStore = create<TriageStore>((set, get) => ({
  records: {},
  loaded: false,
  loadFromStorage: () => {
    set({ records: readRecords(), loaded: true });
    if (typeof window !== 'undefined' && !crossTabListenerRegistered) {
      crossTabListenerRegistered = true;
      window.addEventListener('storage', (event) => {
        if (event.key === TRIAGE_STORAGE_KEY) {
          set({ records: readRecords(), loaded: true });
        }
      });
    }
  },
  setStatus: (input, status) => {
    if (!get().loaded) get().loadFromStorage();
    const fingerprint = fingerprintFinding(input);
    const existing = get().records[fingerprint];
    const record: TriageRecord = {
      fingerprint,
      status,
      note: existing?.note ?? '',
      owner: existing?.owner ?? '',
      target: input.target ?? '',
      findingId: input.finding.id,
      title: input.finding.title,
      updatedAt: new Date().toISOString(),
    };
    const records = trimRecords({ ...get().records, [fingerprint]: record });
    set({ records, loaded: true });
    writeRecords(records);
  },
  setNote: (input, note) => {
    if (!get().loaded) get().loadFromStorage();
    const fingerprint = fingerprintFinding(input);
    const existing = get().records[fingerprint];
    const record: TriageRecord = {
      fingerprint,
      status: existing?.status ?? 'open',
      note: note.slice(0, 2_000),
      owner: existing?.owner ?? '',
      target: input.target ?? '',
      findingId: input.finding.id,
      title: input.finding.title,
      updatedAt: new Date().toISOString(),
    };
    const records = trimRecords({ ...get().records, [fingerprint]: record });
    set({ records, loaded: true });
    writeRecords(records);
  },
  setOwner: (input, owner) => {
    if (!get().loaded) get().loadFromStorage();
    const fingerprint = fingerprintFinding(input);
    const existing = get().records[fingerprint];
    const record: TriageRecord = {
      fingerprint,
      status: existing?.status ?? 'open',
      note: existing?.note ?? '',
      owner: owner.slice(0, 120),
      target: input.target ?? '',
      findingId: input.finding.id,
      title: input.finding.title,
      updatedAt: new Date().toISOString(),
    };
    const records = trimRecords({ ...get().records, [fingerprint]: record });
    set({ records, loaded: true });
    writeRecords(records);
  },
  clearRecord: (fingerprint) => {
    if (!get().loaded) get().loadFromStorage();
    const records = { ...get().records };
    delete records[fingerprint];
    set({ records, loaded: true });
    writeRecords(records);
  },
  clearAll: () => {
    set({ records: {}, loaded: true });
    if (typeof window !== 'undefined') {
      try {
        localStorage.removeItem(TRIAGE_STORAGE_KEY);
      } catch {
        // Nothing to clean up.
      }
    }
  },
}));

export const TRIAGE_LABELS: Record<TriageStatus, string> = {
  open: 'Open',
  'accepted-risk': 'Accepted risk',
  'false-positive': 'False positive',
  fixed: 'Fixed',
};

/** Statuses hidden from exports that should only contain live issues. */
export function isSuppressedStatus(status: TriageStatus | undefined) {
  return status === 'false-positive' || status === 'fixed' || status === 'accepted-risk';
}
