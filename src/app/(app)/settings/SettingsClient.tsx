'use client';

import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import { motion } from 'framer-motion';
import {
  Check,
  Cloud,
  CloudDownload,
  CloudUpload,
  Copy,
  Download,
  Eye,
  EyeOff,
  Info,
  Monitor,
  Moon,
  Settings,
  Sun,
  Trash2,
  Upload,
} from 'lucide-react';
import {
  importCyberKitData,
  useFavoritesStore,
  useHistoryStore,
  useReportsStore,
  validateImportedCyberKitData,
} from '@/lib/store';
import { useLabProgressStore } from '@/lib/store/labs';
import { useTriageStore } from '@/lib/triage';
import { useWatchlistStore } from '@/lib/watchlist/store';
import { invalidatePipelineRecipes } from '@/lib/store/pipeline-recipes';
import { formatDateTime } from '@/lib/utils/datetime';
import {
  decryptSyncData,
  encryptSyncData,
  type EncryptedSyncEnvelope,
} from '@/lib/security/cloud-sync';
import { downloadJsonFile } from '@/lib/utils/download';
import {
  getLastSyncedAtSnapshot,
  getServerLastSyncedAtSnapshot,
  subscribeLastSyncedAt,
  writeLastSyncedAt,
} from '@/lib/store/last-synced';
import {
  getServerThemePreferenceSnapshot,
  readThemePreference,
  saveThemePreference,
  subscribeThemePreference,
  type ThemePreference,
} from '@/components/ThemeProvider';

const SYNC_WRITE_TOKEN_STORAGE_PREFIX = 'cyberkit:syncWriteToken:v1:';

function storedWriteToken(syncId: string) {
  const normalized = syncId.trim();
  if (typeof window === 'undefined' || normalized.length < 8) return '';
  try {
    return localStorage.getItem(`${SYNC_WRITE_TOKEN_STORAGE_PREFIX}${normalized}`) || '';
  } catch {
    return '';
  }
}

function createWriteToken() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

type DangerAction = 'history' | 'favorites' | 'reports' | 'triage' | 'watchlist' | 'labs' | 'recipes' | null;

export default function SettingsPage() {
  const theme = useSyncExternalStore(
    subscribeThemePreference,
    readThemePreference,
    getServerThemePreferenceSnapshot
  );
  const [syncId, setSyncId] = useState('');
  const [syncPassphrase, setSyncPassphrase] = useState('');
  const [syncWriteToken, setSyncWriteToken] = useState('');
  const [showPassphrase, setShowPassphrase] = useState(false);
  const [showWriteToken, setShowWriteToken] = useState(false);
  const [copiedWriteToken, setCopiedWriteToken] = useState(false);
  const [syncStatus, setSyncStatus] = useState('');
  const [syncAction, setSyncAction] = useState<'push' | 'pull' | null>(null);
  const [importStatus, setImportStatus] = useState('');
  const [dangerAction, setDangerAction] = useState<DangerAction>(null);
  const [watchlistCleared, setWatchlistCleared] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const lastSyncedAt = useSyncExternalStore(
    subscribeLastSyncedAt,
    getLastSyncedAtSnapshot,
    getServerLastSyncedAtSnapshot,
  );
  const historyEntries = useHistoryStore((state) => state.entries);
  const loadHistory = useHistoryStore((state) => state.loadFromStorage);
  const clearHistory = useHistoryStore((state) => state.clearHistory);
  const favoriteTools = useFavoritesStore((state) => state.favorites);
  const loadFavorites = useFavoritesStore((state) => state.loadFromStorage);
  const toggleFavorite = useFavoritesStore((state) => state.toggleFavorite);
  const savedReports = useReportsStore((state) => state.reports);
  const loadReports = useReportsStore((state) => state.loadFromStorage);
  const clearReports = useReportsStore((state) => state.clearReports);
  const triageRecords = useTriageStore((state) => state.records);
  const loadTriage = useTriageStore((state) => state.loadFromStorage);
  const clearTriage = useTriageStore((state) => state.clearAll);
  const completedLabs = useLabProgressStore((state) => state.completed);
  const loadLabs = useLabProgressStore((state) => state.loadFromStorage);
  const resetLabs = useLabProgressStore((state) => state.resetProgress);
  const watchTargets = useWatchlistStore((state) => state.state.targets);
  const loadWatchlist = useWatchlistStore((state) => state.load);
  const clearWatchlist = useWatchlistStore((state) => state.clearAll);
  const clearingWatchlist = useWatchlistStore((state) => state.clearing);
  const watchlistBusy = useWatchlistStore((state) =>
    !state.loaded || state.clearing || state.syncing || Boolean(state.runningTargetId)
  );
  const watchlistError = useWatchlistStore((state) => state.syncError);

  useEffect(() => {
    loadHistory();
    loadFavorites();
    loadReports();
    loadTriage();
    loadLabs();
    void loadWatchlist();
  }, [loadFavorites, loadHistory, loadLabs, loadReports, loadTriage, loadWatchlist]);

  const syncing = syncAction !== null;

  const handleThemeChange = (next: ThemePreference) => {
    saveThemePreference(next);
  };

  const handleClearWatchlist = async () => {
    if (dangerAction !== 'watchlist') {
      setWatchlistCleared(false);
      setDangerAction('watchlist');
      return;
    }
    if (await clearWatchlist()) {
      setWatchlistCleared(true);
      setDangerAction(null);
    }
  };

  const rememberLastSyncedAt = (value: string) => {
    writeLastSyncedAt(value);
  };

  const rememberWriteToken = (value: string) => {
    setSyncWriteToken(value);
    try {
      localStorage.setItem(`${SYNC_WRITE_TOKEN_STORAGE_PREFIX}${syncId.trim()}`, value);
      return true;
    } catch {
      return false;
    }
  };

  const buildExportData = () => ({
    version: 1,
    history: historyEntries,
    favorites: favoriteTools,
    reports: savedReports,
    exportedAt: new Date().toISOString(),
  } as const);

  const exportData = () => {
    try {
      downloadJsonFile(`cyberkit-data-${new Date().toISOString().split('T')[0]}.json`, buildExportData());
      setImportStatus('Export written to your downloads folder.');
    } catch (error) {
      setImportStatus(error instanceof Error ? error.message : 'Export failed.');
    }
  };

  const handleImportFileChange = async (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    setImportStatus('');
    try {
      const text = await file.text();
      const data = validateImportedCyberKitData(JSON.parse(text));
      importCyberKitData(data);
      loadHistory();
      loadFavorites();
      loadReports();
      setImportStatus(`Imported ${data.history.length} history entries, ${data.favorites.length} favorites, and ${data.reports.length} reports.`);
    } catch (error) {
      setImportStatus(error instanceof Error ? error.message : 'Invalid file format');
    }
  };

  const copyWriteToken = async () => {
    if (!syncWriteToken) return;
    try {
      await navigator.clipboard.writeText(syncWriteToken);
      setCopiedWriteToken(true);
      window.setTimeout(() => setCopiedWriteToken(false), 1800);
    } catch {
      setSyncStatus('Clipboard access blocked. Reveal and copy the write key manually.');
    }
  };

  const pushCloudSync = async () => {
    setSyncAction('push');
    setSyncStatus('');
    try {
      const envelope = await encryptSyncData(buildExportData(), syncPassphrase);
      const hadWriteToken = Boolean(syncWriteToken.trim());
      const requestWriteToken = syncWriteToken.trim() || createWriteToken();
      let writeTokenSaved = hadWriteToken ? true : rememberWriteToken(requestWriteToken);
      const response = await fetch('/api/sync', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          syncId,
          envelope,
          writeToken: requestWriteToken,
        }),
      });
      const data = await response.json();
      if (!response.ok || !data.success) throw new Error(data.message || data.error || 'Cloud sync failed');
      const returnedWriteToken = typeof data.writeToken === 'string' ? data.writeToken : '';
      const acceptedWriteToken = returnedWriteToken || requestWriteToken;
      if (returnedWriteToken || hadWriteToken) writeTokenSaved = rememberWriteToken(acceptedWriteToken);
      const syncedAt = typeof data.syncedAt === 'string' ? data.syncedAt : new Date().toISOString();
      rememberLastSyncedAt(syncedAt);
      const expiry = typeof data.expiresAt === 'string' ? `; expires ${formatDateTime(data.expiresAt)}` : '';
      const keyNotice = data.created
        ? writeTokenSaved
          ? '. A backup write key was created and saved in this browser; copy it to any other device that may update this backup'
          : '. A backup write key was created but browser storage is unavailable; copy the visible key now'
        : '';
      setSyncStatus(`Encrypted backup synced at ${formatDateTime(syncedAt)}${expiry}${keyNotice}`);
    } catch (error) {
      setSyncStatus(error instanceof Error ? error.message : 'Cloud sync failed');
    } finally {
      setSyncAction(null);
    }
  };

  const pullCloudSync = async () => {
    setSyncAction('pull');
    setSyncStatus('');
    try {
      const response = await fetch('/api/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ syncId }),
      });
      const data = await response.json();
      if (!response.ok || !data.success) throw new Error(data.message || data.error || 'Cloud restore failed');
      if (data.expired) {
        throw new Error(
          typeof data.expiresAt === 'string'
            ? `Cloud backup expired at ${formatDateTime(data.expiresAt)}.`
            : 'Cloud backup has expired.'
        );
      }
      if (!data.found || !data.envelope) throw new Error('No cloud data found for this Sync ID');
      const decrypted = await decryptSyncData<unknown>(
        data.envelope as EncryptedSyncEnvelope,
        syncPassphrase
      );
      const imported = validateImportedCyberKitData(decrypted);
      importCyberKitData(imported);
      loadHistory();
      loadFavorites();
      loadReports();
      rememberLastSyncedAt(new Date().toISOString());
      setSyncStatus(`Cloud restore completed with ${imported.history.length} history entries, ${imported.favorites.length} favorites, and ${imported.reports.length} reports.`);
    } catch (error) {
      setSyncStatus(error instanceof Error ? error.message : 'Cloud restore failed');
    } finally {
      setSyncAction(null);
    }
  };

  const clearRecipes = () => {
    try {
      for (const key of Object.keys(localStorage)) {
        if (key.startsWith('cyberkit:pipeline-recipes:')) {
          localStorage.removeItem(key);
        }
      }
      invalidatePipelineRecipes();
    } catch {
      // Ignore storage errors.
    }
  };

  const triageCount = Object.keys(triageRecords).length;

  return (
    <div className="page-shell-tight max-w-3xl space-y-6">
      <motion.div initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }}>
        <h1 className="text-2xl font-bold flex items-center gap-2"><Settings size={24} className="text-cyber-cyan" aria-hidden="true" /> Settings</h1>
        <p className="mt-1 max-w-2xl text-sm text-muted-foreground">
          Manage appearance, local data, encrypted sync behavior, and destructive actions from one control surface.
        </p>
      </motion.div>

      <div className="glass-card p-5 space-y-4">
        <div>
          <h2 className="font-semibold text-sm">Appearance</h2>
          <p className="mt-1 text-xs text-muted-foreground">Switch between Dark, Light, or your operating system theme.</p>
        </div>
        <div className="tab-bar settings-theme-options" role="radiogroup" aria-label="Color theme">
          {([
            { id: 'dark', label: 'Dark', icon: Moon },
            { id: 'light', label: 'Light', icon: Sun },
            { id: 'system', label: 'System', icon: Monitor },
          ] as const).map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              role="radio"
              aria-checked={theme === id}
              onClick={() => handleThemeChange(id)}
              className={`tab-item inline-flex items-center gap-2 ${theme === id ? 'active' : ''}`}
            >
              <Icon size={14} aria-hidden="true" /> {label}
            </button>
          ))}
        </div>
      </div>

      <div className="glass-card p-5 space-y-4">
        <h2 className="font-semibold text-sm flex items-center gap-2"><Info size={14} aria-hidden="true" /> Data Summary</h2>
        <div className="grid grid-cols-2 gap-3 text-center sm:grid-cols-3">
          <div className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3">
            <div className="text-lg font-bold">{historyEntries.length}</div>
            <div className="text-xs text-muted-foreground">History Entries</div>
          </div>
          <div className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3">
            <div className="text-lg font-bold">{favoriteTools.length}</div>
            <div className="text-xs text-muted-foreground">Favorite Tools</div>
          </div>
          <div className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3">
            <div className="text-lg font-bold">{savedReports.length}</div>
            <div className="text-xs text-muted-foreground">Saved Reports</div>
          </div>
          <div className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3">
            <div className="text-lg font-bold">{watchTargets.length}</div>
            <div className="text-xs text-muted-foreground">Watchlist Targets</div>
          </div>
          <div className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3">
            <div className="text-lg font-bold">{triageCount}</div>
            <div className="text-xs text-muted-foreground">Triaged Findings</div>
          </div>
          <div className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3">
            <div className="text-lg font-bold">{completedLabs.length}</div>
            <div className="text-xs text-muted-foreground">Labs Completed</div>
          </div>
        </div>
      </div>

      <div className="glass-card p-5 space-y-4">
        <h2 className="font-semibold text-sm">Data Management</h2>
        <input
          ref={fileInputRef}
          type="file"
          accept=".json"
          tabIndex={-1}
          onChange={(event) => void handleImportFileChange(event)}
          className="sr-only"
          aria-label="Import CyberKit JSON export"
        />
        <div className="flex flex-wrap gap-3">
          <button type="button" onClick={exportData} className="btn-cyber btn-secondary flex-1"><Download size={14} aria-hidden="true" /> Export All Data</button>
          <button type="button" onClick={() => fileInputRef.current?.click()} className="btn-cyber btn-secondary flex-1"><Upload size={14} aria-hidden="true" /> Import Data</button>
        </div>
        {importStatus && <p role="status" className="text-sm text-muted-foreground">{importStatus}</p>}
      </div>

      {/* Cloud Sync */}
      <div className="glass-card p-5 space-y-4">
        <h2 className="font-semibold text-sm flex items-center gap-2"><Cloud size={14} aria-hidden="true" /> Cloud Sync</h2>
        <label className="block text-xs text-muted-foreground" htmlFor="cloud-sync-id">Sync ID</label>
        <input
          id="cloud-sync-id"
          value={syncId}
          onChange={(event) => {
            const value = event.target.value;
            setSyncId(value);
            setSyncWriteToken(storedWriteToken(value));
          }}
          className="input-cyber text-sm"
          type="text"
          placeholder="team-device-backup"
          minLength={8}
          maxLength={128}
          autoComplete="off"
        />
        <label className="block text-xs text-muted-foreground" htmlFor="cloud-sync-passphrase">Encryption passphrase</label>
        <div className="relative">
          <input
            id="cloud-sync-passphrase"
            value={syncPassphrase}
            onChange={(event) => setSyncPassphrase(event.target.value)}
            className="input-cyber pr-11 text-sm"
            type={showPassphrase ? 'text' : 'password'}
            placeholder="At least 16 characters"
            minLength={16}
            maxLength={256}
            autoComplete="new-password"
          />
          <button
            type="button"
            onClick={() => setShowPassphrase((value) => !value)}
            className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
            aria-label={showPassphrase ? 'Hide passphrase' : 'Show passphrase'}
            aria-pressed={showPassphrase}
          >
            {showPassphrase ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
          </button>
        </div>
        <label className="block text-xs text-muted-foreground" htmlFor="cloud-sync-write-token">
          Backup write key (required to replace an existing backup)
        </label>
        <div className="flex gap-2">
          <div className="relative flex-1">
            <input
              id="cloud-sync-write-token"
              value={syncWriteToken}
              onChange={(event) => setSyncWriteToken(event.target.value)}
              className="input-cyber pr-11 font-mono text-sm"
              type={showWriteToken ? 'text' : 'password'}
              placeholder="Created on first push; paste here on another device"
              maxLength={43}
              autoComplete="off"
              spellCheck={false}
            />
            <button
              type="button"
              onClick={() => setShowWriteToken((value) => !value)}
              className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
              aria-label={showWriteToken ? 'Hide backup write key' : 'Show backup write key'}
              aria-pressed={showWriteToken}
            >
              {showWriteToken ? <EyeOff size={16} aria-hidden="true" /> : <Eye size={16} aria-hidden="true" />}
            </button>
          </div>
          {syncWriteToken && (
            <button
              type="button"
              onClick={() => void copyWriteToken()}
              className="btn-cyber btn-secondary btn-sm shrink-0"
              aria-label="Copy backup write key"
            >
              {copiedWriteToken ? <Check size={14} className="text-cyber-green" aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
              {copiedWriteToken ? 'Copied' : 'Copy'}
            </button>
          )}
        </div>
        <div className="rounded-xl border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] p-3 text-xs leading-5 text-muted-foreground">
          Your browser encrypts exports with AES-256-GCM. The key is derived locally with
          PBKDF2-SHA-256 and a random salt. The server receives the Sync ID, encrypted envelope,
          and a random write key when an existing backup is updated. Only a hash of that write
          key is stored. The passphrase and plaintext are never sent or stored, and backups expire
          automatically after 30 days.
        </div>
        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            onClick={() => void pushCloudSync()}
            disabled={syncing || syncId.trim().length < 8 || syncPassphrase.length < 16}
            className="btn-cyber btn-secondary flex-1 disabled:opacity-50"
          >
            {syncAction === 'push' ? (
              <span className="w-3.5 h-3.5 border-2 border-current border-t-transparent rounded-full animate-spin" aria-hidden="true" />
            ) : (
              <CloudUpload size={14} aria-hidden="true" />
            )}
            {syncAction === 'push' ? 'Pushing...' : 'Push Backup'}
          </button>
          <button
            type="button"
            onClick={() => void pullCloudSync()}
            disabled={syncing || syncId.trim().length < 8 || syncPassphrase.length < 16}
            className="btn-cyber btn-secondary flex-1 disabled:opacity-50"
          >
            {syncAction === 'pull' ? (
              <span className="w-3.5 h-3.5 border-2 border-current border-t-transparent rounded-full animate-spin" aria-hidden="true" />
            ) : (
              <CloudDownload size={14} aria-hidden="true" />
            )}
            {syncAction === 'pull' ? 'Pulling...' : 'Pull Restore'}
          </button>
        </div>
        <p className="text-xs text-muted-foreground">
          Last synced at: {lastSyncedAt ? formatDateTime(lastSyncedAt) : 'Never'}
        </p>
        {syncStatus && <p role="status" className="rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] px-3 py-2 text-xs text-muted-foreground">{syncStatus}</p>}
      </div>

      <div className="glass-card space-y-4 border-status-fail/20 p-5">
        <h2 className="font-semibold text-sm text-cyber-red">Danger Zone</h2>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => {
              if (dangerAction === 'history') {
                clearHistory();
                setDangerAction(null);
                return;
              }
              setDangerAction('history');
            }}
            className="btn-cyber btn-danger text-sm"
          >
            <Trash2 size={14} aria-hidden="true" /> {dangerAction === 'history' ? 'Confirm clear history' : `Clear History (${historyEntries.length})`}
          </button>
          <button
            type="button"
            onClick={() => {
              if (dangerAction === 'favorites') {
                favoriteTools.forEach((favorite) => toggleFavorite(favorite));
                setDangerAction(null);
                return;
              }
              setDangerAction('favorites');
            }}
            className="btn-cyber btn-danger text-sm"
          >
            <Trash2 size={14} aria-hidden="true" /> {dangerAction === 'favorites' ? 'Confirm clear favorites' : `Clear Favorites (${favoriteTools.length})`}
          </button>
          <button
            type="button"
            onClick={() => {
              if (dangerAction === 'reports') {
                clearReports();
                setDangerAction(null);
                return;
              }
              setDangerAction('reports');
            }}
            className="btn-cyber btn-danger text-sm"
          >
            <Trash2 size={14} aria-hidden="true" /> {dangerAction === 'reports' ? 'Confirm clear reports' : `Clear Reports (${savedReports.length})`}
          </button>
          <button
            type="button"
            onClick={() => {
              if (dangerAction === 'triage') {
                clearTriage();
                setDangerAction(null);
                return;
              }
              setDangerAction('triage');
            }}
            className="btn-cyber btn-danger text-sm"
          >
            <Trash2 size={14} aria-hidden="true" /> {dangerAction === 'triage' ? 'Confirm clear triage' : `Clear Triage (${triageCount})`}
          </button>
          <button
            type="button"
            onClick={() => void handleClearWatchlist()}
            disabled={watchlistBusy || watchTargets.length === 0}
            aria-describedby={dangerAction === 'watchlist' ? 'clear-watchlist-description' : undefined}
            className="btn-cyber btn-danger text-sm"
          >
            <Trash2 size={14} aria-hidden="true" /> {clearingWatchlist ? 'Clearing watchlist…' : dangerAction === 'watchlist' ? 'Confirm clear watchlist' : `Clear Watchlist (${watchTargets.length})`}
          </button>
          <button
            type="button"
            onClick={() => {
              if (dangerAction === 'labs') {
                resetLabs();
                setDangerAction(null);
                return;
              }
              setDangerAction('labs');
            }}
            className="btn-cyber btn-danger text-sm"
          >
            <Trash2 size={14} aria-hidden="true" /> {dangerAction === 'labs' ? 'Confirm reset labs' : `Reset Lab Progress (${completedLabs.length})`}
          </button>
          <button
            type="button"
            onClick={() => {
              if (dangerAction === 'recipes') {
                clearRecipes();
                setDangerAction(null);
                return;
              }
              setDangerAction('recipes');
            }}
            className="btn-cyber btn-danger text-sm sm:col-span-2"
          >
            <Trash2 size={14} aria-hidden="true" /> {dangerAction === 'recipes' ? 'Confirm clear saved recipes' : 'Clear Saved Pipeline Recipes'}
          </button>
        </div>
        {dangerAction === 'watchlist' && (
          <p id="clear-watchlist-description" className="text-sm text-muted-foreground">
            Clear all tracked targets, snapshots, and alerts from this browser and its synced copy.
          </p>
        )}
        {dangerAction === 'watchlist' && watchlistError && (
          <p role="alert" className="text-sm text-status-fail">Could not clear watchlist. {watchlistError}</p>
        )}
        {watchlistCleared && <p role="status" className="text-sm text-muted-foreground">Watchlist cleared.</p>}
        {dangerAction && !clearingWatchlist && (
          <button type="button" onClick={() => setDangerAction(null)} className="btn-cyber btn-ghost w-full text-sm">
            Cancel destructive action
          </button>
        )}
      </div>

      <div className="text-center text-xs text-muted-foreground py-4">
        History, favorites, triage decisions, lab progress, and saved reports are stored locally in your browser. Password, HMAC, random-string, file-triage, secret-scanner, and JWT panels never write inputs or results to history, reports, analytics, or localStorage.
      </div>
    </div>
  );
}
