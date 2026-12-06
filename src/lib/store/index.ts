import { create } from 'zustand';
import type { ScanHistoryEntry, SavedReport } from '../tools/types';
import {
  filterPrivateHistory,
  filterPrivateReports,
  isPersistenceRestrictedTool,
  containsPersistenceRestrictedTool,
} from '@/lib/security/privacy';

export const STORAGE_KEYS = {
  history: 'cyberkit-history:v1',
  historyLegacy: 'cyberkit-history',
  favorites: 'cyberkit-favorites:v1',
  favoritesLegacy: 'cyberkit-favorites',
  reports: 'cyberkit-reports:v1',
  reportsLegacy: 'cyberkit-reports',
} as const;

export interface CyberKitExportData {
  version: 1;
  history: ScanHistoryEntry[];
  favorites: string[];
  reports: SavedReport[];
  exportedAt: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Persistence never throws into the UI. Private browsing, disabled storage, and
 * a full quota are all recoverable: the in-memory store stays authoritative and
 * the write is simply skipped.
 */
function writeStoredJson(key: string, value: unknown) {
  if (typeof window === 'undefined') return;
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // Storage unavailable or over quota; state remains in memory.
  }
}

function removeStored(key: string) {
  if (typeof window === 'undefined') return;
  try {
    localStorage.removeItem(key);
  } catch {
    // Nothing to clean up when storage is unreachable.
  }
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

export function isScanHistoryEntry(value: unknown): value is ScanHistoryEntry {
  return (
    isRecord(value) &&
    typeof value.id === 'string' &&
    typeof value.toolId === 'string' &&
    typeof value.toolName === 'string' &&
    typeof value.input === 'string' &&
    typeof value.resultSummary === 'string' &&
    typeof value.rawResult === 'string' &&
    (value.status === 'success' || value.status === 'error' || value.status === 'warning') &&
    typeof value.createdAt === 'string' &&
    !Number.isNaN(Date.parse(value.createdAt))
  );
}

export function isSavedReport(value: unknown): value is SavedReport {
  return (
    isRecord(value) &&
    typeof value.id === 'string' &&
    typeof value.title === 'string' &&
    typeof value.target === 'string' &&
    typeof value.content === 'string' &&
    (value.format === 'markdown' || value.format === 'json') &&
    isStringArray(value.toolsUsed) &&
    typeof value.createdAt === 'string' &&
    typeof value.updatedAt === 'string' &&
    !Number.isNaN(Date.parse(value.createdAt)) &&
    !Number.isNaN(Date.parse(value.updatedAt))
  );
}

function parseArrayFromStorage<T>(
  key: string,
  validator: (value: unknown) => value is T,
  legacyKey?: string
): { items: T[]; changed: boolean; existed: boolean } {
  if (typeof window === 'undefined') return { items: [], changed: false, existed: false };

  const read = (storageKey: string): { items: T[]; dropped: boolean } | null => {
    const stored = localStorage.getItem(storageKey);
    if (!stored) return null;
    const parsed: unknown = JSON.parse(stored);
    if (!Array.isArray(parsed)) {
      throw new Error(`Invalid data in ${storageKey}`);
    }
    const valid = parsed.filter(validator);
    return { items: valid, dropped: valid.length !== parsed.length };
  };

  try {
    const current = read(key);
    if (current) return { items: current.items, changed: current.dropped, existed: true };
  } catch {
    removeStored(key);
  }

  if (!legacyKey) return { items: [], changed: false, existed: false };

  try {
    const legacy = read(legacyKey);
    if (!legacy) return { items: [], changed: false, existed: false };
    writeStoredJson(key, legacy.items);
    removeStored(legacyKey);
    return { items: legacy.items, changed: false, existed: true };
  } catch {
    removeStored(legacyKey);
    return { items: [], changed: false, existed: false };
  }
}

export function validateImportedCyberKitData(value: unknown): CyberKitExportData {
  if (!isRecord(value)) throw new Error('Import file must contain a JSON object.');

  const history = value.history === undefined ? [] : value.history;
  const favorites = value.favorites === undefined ? [] : value.favorites;
  const reports = value.reports === undefined ? [] : value.reports;

  if (!Array.isArray(history) || !history.every(isScanHistoryEntry)) {
    throw new Error('Import file has an invalid history shape.');
  }
  if (!isStringArray(favorites)) {
    throw new Error('Import file has an invalid favorites shape.');
  }
  if (!Array.isArray(reports) || !reports.every(isSavedReport)) {
    throw new Error('Import file has an invalid reports shape.');
  }

  return {
    version: 1,
    history: filterPrivateHistory(history).slice(0, 200),
    favorites: Array.from(new Set(favorites.filter((toolId) => toolId.length <= 100))).slice(0, 100),
    reports: filterPrivateReports(reports).slice(0, 100),
    exportedAt: typeof value.exportedAt === 'string' ? value.exportedAt : new Date().toISOString(),
  };
}

export function importCyberKitData(data: CyberKitExportData) {
  if (typeof window === 'undefined') return;
  writeStoredJson(STORAGE_KEYS.history, filterPrivateHistory(data.history));
  writeStoredJson(STORAGE_KEYS.favorites, data.favorites);
  writeStoredJson(STORAGE_KEYS.reports, filterPrivateReports(data.reports));
}

// ══════════ History Store ══════════

interface HistoryStore {
  entries: ScanHistoryEntry[];
  hydrated: boolean;
  addEntry: (entry: Omit<ScanHistoryEntry, 'id' | 'createdAt'>) => void;
  removeEntry: (id: string) => void;
  clearHistory: () => void;
  loadFromStorage: () => void;
}

export const useHistoryStore = create<HistoryStore>((set, get) => ({
  entries: [],
  hydrated: false,
  addEntry: (entry) => {
    if (isPersistenceRestrictedTool(entry.toolId)) return;
    if (!get().hydrated) get().loadFromStorage();
    const newEntry: ScanHistoryEntry = {
      ...entry,
      id: crypto.randomUUID(),
      createdAt: new Date().toISOString(),
    };
    const entries = [newEntry, ...get().entries].slice(0, 200);
    set({ entries, hydrated: true });
    writeStoredJson(STORAGE_KEYS.history, entries);
  },
  removeEntry: (id) => {
    if (!get().hydrated) get().loadFromStorage();
    const entries = get().entries.filter((e) => e.id !== id);
    set({ entries, hydrated: true });
    writeStoredJson(STORAGE_KEYS.history, entries);
  },
  clearHistory: () => {
    set({ entries: [], hydrated: true });
    removeStored(STORAGE_KEYS.history);
    removeStored(STORAGE_KEYS.historyLegacy);
  },
  loadFromStorage: () => {
    if (typeof window === 'undefined') return;
    const raw = parseArrayFromStorage(STORAGE_KEYS.history, isScanHistoryEntry, STORAGE_KEYS.historyLegacy);
    const entries = filterPrivateHistory(raw.items);
    if (raw.existed && (raw.changed || entries.length !== raw.items.length)) {
      writeStoredJson(STORAGE_KEYS.history, entries);
    }
    set({ entries, hydrated: true });
  },
}));

// ══════════ Favorites Store ══════════

interface FavoritesStore {
  favorites: string[];
  hydrated: boolean;
  toggleFavorite: (toolId: string) => void;
  isFavorite: (toolId: string) => boolean;
  loadFromStorage: () => void;
}

export const useFavoritesStore = create<FavoritesStore>((set, get) => ({
  favorites: [],
  hydrated: false,
  toggleFavorite: (toolId) => {
    if (!get().hydrated) get().loadFromStorage();
    const favs = get().favorites;
    const next = favs.includes(toolId) ? favs.filter((f) => f !== toolId) : [...favs, toolId];
    set({ favorites: next, hydrated: true });
    writeStoredJson(STORAGE_KEYS.favorites, next);
  },
  isFavorite: (toolId) => get().favorites.includes(toolId),
  loadFromStorage: () => {
    if (typeof window === 'undefined') return;
    const raw = parseArrayFromStorage(
      STORAGE_KEYS.favorites,
      (value): value is string => typeof value === 'string',
      STORAGE_KEYS.favoritesLegacy
    );
    const next = Array.from(new Set(raw.items.filter((toolId) => toolId.length <= 100))).slice(0, 100);
    if (raw.existed && (raw.changed || next.length !== raw.items.length)) {
      writeStoredJson(STORAGE_KEYS.favorites, next);
    }
    set({ favorites: next, hydrated: true });
  },
}));

// ══════════ Reports Store ══════════

interface ReportsStore {
  reports: SavedReport[];
  hydrated: boolean;
  addReport: (report: Omit<SavedReport, 'id' | 'createdAt' | 'updatedAt'>) => void;
  removeReport: (id: string) => void;
  clearReports: () => void;
  loadFromStorage: () => void;
}

export const useReportsStore = create<ReportsStore>((set, get) => ({
  reports: [],
  hydrated: false,
  addReport: (report) => {
    if (containsPersistenceRestrictedTool(report.toolsUsed)) return;
    if (!get().hydrated) get().loadFromStorage();
    const now = new Date().toISOString();
    const newReport: SavedReport = { ...report, id: crypto.randomUUID(), createdAt: now, updatedAt: now };
    const reports = [newReport, ...get().reports].slice(0, 100);
    set({ reports, hydrated: true });
    writeStoredJson(STORAGE_KEYS.reports, reports);
  },
  removeReport: (id) => {
    if (!get().hydrated) get().loadFromStorage();
    const reports = get().reports.filter((r) => r.id !== id);
    set({ reports, hydrated: true });
    writeStoredJson(STORAGE_KEYS.reports, reports);
  },
  clearReports: () => {
    set({ reports: [], hydrated: true });
    removeStored(STORAGE_KEYS.reports);
    removeStored(STORAGE_KEYS.reportsLegacy);
  },
  loadFromStorage: () => {
    if (typeof window === 'undefined') return;
    const raw = parseArrayFromStorage(STORAGE_KEYS.reports, isSavedReport, STORAGE_KEYS.reportsLegacy);
    const reports = filterPrivateReports(raw.items);
    if (raw.existed && (raw.changed || reports.length !== raw.items.length)) {
      writeStoredJson(STORAGE_KEYS.reports, reports);
    }
    set({ reports, hydrated: true });
  },
}));
