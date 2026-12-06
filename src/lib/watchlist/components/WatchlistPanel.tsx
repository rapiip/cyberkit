'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { Activity, AlertTriangle, Calendar, Clock, ExternalLink, Globe, Plus, Trash2 } from 'lucide-react';
import {
  latestSnapshots,
  useWatchlistStore,
} from '@/lib/watchlist/store';
import { WATCH_INTERVAL_PRESETS, WATCH_LIMITS, type WatchDepth, type WatchTarget } from '@/lib/watchlist/types';
import { formatDateTime } from '@/lib/utils/datetime';

function statusBadge(status: WatchTarget['lastStatus']) {
  if (status === 'ok') return <span className="badge badge-green">OK</span>;
  if (status === 'regression') return <span className="badge badge-amber">Regression</span>;
  if (status === 'error') return <span className="badge badge-red">Failed</span>;
  return <span className="badge badge-cyan">Never run</span>;
}

function intervalLabel(hours: number) {
  if (hours < 48) return `every ${hours}h`;
  return `every ${Math.round(hours / 24)}d`;
}

function nextIntervalPreset(current: number): number {
  const index = WATCH_INTERVAL_PRESETS.findIndex((preset) => preset > current);
  return index >= 0 ? WATCH_INTERVAL_PRESETS[index] : WATCH_INTERVAL_PRESETS[0];
}

export default function WatchlistPanel() {
  const state = useWatchlistStore((store) => store.state);
  const loaded = useWatchlistStore((store) => store.loaded);
  const syncing = useWatchlistStore((store) => store.syncing);
  const runningTargetId = useWatchlistStore((store) => store.runningTargetId);
  const syncError = useWatchlistStore((store) => store.syncError);
  const load = useWatchlistStore((store) => store.load);
  const addTarget = useWatchlistStore((store) => store.addTarget);
  const addTargets = useWatchlistStore((store) => store.addTargets);
  const updateTarget = useWatchlistStore((store) => store.updateTarget);
  const removeTarget = useWatchlistStore((store) => store.removeTarget);
  const runTarget = useWatchlistStore((store) => store.runTarget);
  const runDue = useWatchlistStore((store) => store.runDue);
  const acknowledgeAlert = useWatchlistStore((store) => store.acknowledgeAlert);
  const clearAlerts = useWatchlistStore((store) => store.clearAlerts);

  const [url, setUrl] = useState('');
  const [label, setLabel] = useState('');
  const [scanDepth, setScanDepth] = useState<WatchDepth>('standard');
  const [intervalHours, setIntervalHours] = useState(24);
  const [formMessage, setFormMessage] = useState<string | null>(null);
  const [bulk, setBulk] = useState('');
  const [bulkMessage, setBulkMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!loaded) void load();
  }, [loaded, load]);

  const latest = latestSnapshots(state);
  const active = state.alerts.filter((alert) => !alert.acknowledged);

  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    const added = addTarget({ url, label, scanDepth, intervalHours });
    if (!added) {
      setFormMessage('Target could not be added. It may already be tracked, the URL may be invalid, or the limit was reached.');
      return;
    }
    setUrl('');
    setLabel('');
    setFormMessage(`Tracking ${added.label} (${intervalLabel(added.intervalHours)}).`);
  };

  return (
    <div className="page-shell space-y-6">
      <header className="glass-card p-6 md:p-8">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <p className="app-section-label mb-2">Continuous posture</p>
            <h1 className="text-2xl font-semibold tracking-[-.045em] md:text-4xl">Watchlist</h1>
            <p className="mt-2 max-w-3xl text-sm leading-relaxed text-muted-foreground">
              Track targets, re-audit them on a schedule, and keep a diff of new findings. The watch ID is generated in this browser; the server stores only its hash.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void runDue()}
            disabled={syncing || state.targets.length === 0}
            className="btn-cyber btn-primary btn-sm disabled:opacity-50"
          >
            <Activity size={14} aria-hidden="true" /> {syncing && !runningTargetId ? 'Running...' : 'Run due targets'}
          </button>
        </div>
      </header>

      <section className="glass-card p-6" aria-labelledby="add-target-heading">
        <h2 id="add-target-heading" className="text-sm font-semibold">Add target</h2>
        <p className="mt-1 text-xs text-muted-foreground">
          {state.targets.length} / {WATCH_LIMITS.maxTargets} targets tracked.
        </p>
        <form onSubmit={submit} className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-[minmax(0,1fr)_160px_115px_120px_auto]">
          <input
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            placeholder="example.com or https://example.com"
            aria-label="Target URL"
            required
            className="input-cyber px-3 py-2 text-sm sm:col-span-2 lg:col-span-1"
          />
          <input
            value={label}
            onChange={(event) => setLabel(event.target.value)}
            placeholder="Label (optional)"
            aria-label="Target label"
            className="input-cyber px-3 py-2 text-sm"
          />
          <select
            value={scanDepth}
            onChange={(event) => setScanDepth(event.target.value as WatchDepth)}
            aria-label="Scan depth"
            className="input-cyber px-3 py-2 text-sm"
          >
            <option value="standard">Standard</option>
            <option value="deep">Deep</option>
          </select>
          <select
            value={intervalHours}
            onChange={(event) => setIntervalHours(Number(event.target.value))}
            aria-label="Re-audit interval"
            className="input-cyber px-3 py-2 text-sm"
          >
            <option value={6}>Every 6h</option>
            <option value={12}>Every 12h</option>
            <option value={24}>Daily</option>
            <option value={72}>Every 3d</option>
            <option value={168}>Weekly</option>
          </select>
          <button type="submit" className="btn-cyber btn-primary btn-sm" disabled={!url.trim()}>
            <Plus size={14} aria-hidden="true" /> Track
          </button>
        </form>
        {formMessage && <p className="mt-3 text-xs text-muted-foreground" role="status">{formMessage}</p>}
        {syncError && <p className="mt-3 text-xs text-status-fail" role="alert">{syncError}</p>}

        <details className="mt-4 rounded-xl border border-border bg-surface p-4">
          <summary className="cursor-pointer text-xs font-semibold text-foreground">Batch add targets</summary>
          <p className="mt-2 text-xs text-muted-foreground">One URL per line, each uses the depth and interval above.</p>
          <textarea
            value={bulk}
            onChange={(event) => setBulk(event.target.value)}
            aria-label="Batch URLs to track"
            rows={4}
            placeholder={'example.com\nhttps://status.example.net\napi.example.org'}
            className="input-cyber mt-3 w-full px-3 py-2 text-sm"
          />
          <div className="mt-3 flex items-center gap-3">
            <button
              type="button"
              onClick={() => {
                const urls = bulk.split(/\r?\n|,/).map((entry) => entry.trim()).filter(Boolean);
                const added = addTargets(urls.map((entry) => ({ url: entry, scanDepth, intervalHours })));
                setBulkMessage(`${added.length} of ${urls.length} target(s) added.`);
                if (added.length > 0) setBulk('');
              }}
              className="btn-cyber btn-secondary btn-sm"
              disabled={!bulk.trim()}
            >
              <Plus size={14} aria-hidden="true" /> Add batch
            </button>
            {bulkMessage && <span className="text-xs text-muted-foreground" role="status">{bulkMessage}</span>}
          </div>
        </details>
      </section>

      {active.length > 0 && (
        <section className="glass-card p-6" aria-labelledby="alerts-heading">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 id="alerts-heading" className="flex items-center gap-2 text-sm font-semibold">
              <AlertTriangle size={15} className="text-status-warn" aria-hidden="true" /> {active.length} unresolved alert{active.length === 1 ? '' : 's'}
            </h2>
            <button type="button" onClick={clearAlerts} className="btn-cyber btn-ghost btn-sm">
              Clear all
            </button>
          </div>
          <ul className="mt-4 space-y-2">
            {state.alerts.slice().reverse().slice(0, 20).map((alert) => (
              <li key={`${alert.id}-${alert.createdAt}`} className="flex flex-wrap items-start justify-between gap-3 rounded-xl border border-border bg-surface px-4 py-3">
                <div className="min-w-0">
                  <p className="text-sm">
                    <span className="font-semibold text-foreground">{alert.targetLabel}</span>{' '}
                    <span className="text-muted-foreground">{alert.message}</span>
                  </p>
                  <p className="mt-1 font-mono text-[11px] text-muted-foreground">{formatDateTime(alert.createdAt)}</p>
                </div>
                {!alert.acknowledged && (
                  <button type="button" onClick={() => acknowledgeAlert(alert.id)} className="btn-cyber btn-secondary btn-sm shrink-0">
                    Acknowledge
                  </button>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="space-y-4" aria-labelledby="targets-heading">
        <h2 id="targets-heading" className="text-sm font-semibold">Tracked targets</h2>
        {!loaded ? (
          <p className="text-sm text-muted-foreground">Loading watchlist...</p>
        ) : state.targets.length === 0 ? (
          <div className="glass-card p-6 text-sm text-muted-foreground">
            No targets tracked yet. Add one above, or use <strong className="font-semibold text-foreground">Track target</strong> on any audit result.
          </div>
        ) : (
          <div className="grid gap-4 lg:grid-cols-2">
            {state.targets.map((target) => {
              const snapshot = latest[target.id];
              const targetAlerts = active.filter((alert) => alert.targetId === target.id);
              const isThisRunning = runningTargetId === target.id;
              return (
                <article key={target.id} className="glass-card overflow-hidden">
                  <div className="flex items-start justify-between gap-3 border-b border-border px-5 py-4">
                    <div className="min-w-0">
                      <p className="truncate text-sm font-semibold">{target.label}</p>
                      <p className="mt-1 break-all font-mono text-[11px] text-muted-foreground">{target.url}</p>
                    </div>
                    {statusBadge(target.lastStatus)}
                  </div>
                  <div className="grid grid-cols-2 gap-3 px-5 py-4 text-sm sm:grid-cols-4">
                    <div>
                      <p className="text-[11px] text-muted-foreground">Score</p>
                      <p className="font-mono text-lg font-semibold">{target.lastScore ?? '--'}</p>
                    </div>
                    <div>
                      <p className="text-[11px] text-muted-foreground">Grade</p>
                      <p className="font-mono text-lg font-semibold">{target.lastGrade ?? '--'}</p>
                    </div>
                    <div>
                      <p className="text-[11px] text-muted-foreground">Findings</p>
                      <p className="font-mono text-lg font-semibold">{snapshot?.findingIds.length ?? '--'}</p>
                    </div>
                    <div>
                      <p className="text-[11px] text-muted-foreground">Interval</p>
                      <p className="text-sm font-semibold">{intervalLabel(target.intervalHours)}</p>
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 border-t border-border px-5 py-3 text-xs text-muted-foreground">
                    <Globe size={13} aria-hidden="true" /> {target.scanDepth} · {target.enabled ? 'enabled' : 'paused'}
                    {target.lastRunAt && <span className="ml-auto font-mono">{formatDateTime(target.lastRunAt)}</span>}
                  </div>
                  {target.lastError && <p className="border-t border-border px-5 py-3 text-xs text-status-fail">{target.lastError}</p>}
                  {targetAlerts.length > 0 && (
                    <p className="border-t border-border px-5 py-3 text-xs text-status-warn">
                      {targetAlerts.length} unresolved alert{targetAlerts.length === 1 ? '' : 's'} for this target.
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2 border-t border-border px-5 py-3">
                    <button
                      type="button"
                      onClick={() => void runTarget(target.id)}
                      disabled={syncing}
                      className="btn-cyber btn-primary btn-sm disabled:opacity-50"
                    >
                      <Activity size={14} aria-hidden="true" /> {isThisRunning ? 'Running...' : 'Run now'}
                    </button>
                    <Link
                      href={`/audit?url=${encodeURIComponent(target.url)}`}
                      className="btn-cyber btn-secondary btn-sm"
                    >
                      <ExternalLink size={14} aria-hidden="true" /> Audit
                    </Link>
                    <button
                      type="button"
                      onClick={() => updateTarget(target.id, { enabled: !target.enabled })}
                      className="btn-cyber btn-secondary btn-sm"
                    >
                      <Clock size={14} aria-hidden="true" /> {target.enabled ? 'Pause' : 'Resume'}
                    </button>
                    <button
                      type="button"
                      onClick={() => updateTarget(target.id, { intervalHours: nextIntervalPreset(target.intervalHours) })}
                      className="btn-cyber btn-secondary btn-sm"
                    >
                      <Calendar size={14} aria-hidden="true" /> Change interval
                    </button>
                    <button
                      type="button"
                      onClick={() => removeTarget(target.id)}
                      className="btn-cyber btn-ghost btn-sm text-status-fail hover:text-status-fail"
                    >
                      <Trash2 size={14} aria-hidden="true" /> Remove
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
