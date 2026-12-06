'use client';

import { useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, Check, Clock, ExternalLink, History, Trash2, XCircle } from 'lucide-react';
import { useHistoryStore } from '@/lib/store';
import Link from 'next/link';
import { allToolMetadata } from '@/lib/tools/metadata';
import { getWorkspaceToolHref } from '@/lib/tools/workspace-navigation';
import StatePanel from '@/components/ui/StatePanel';
import StatusBadge from '@/components/ui/StatusBadge';
import { formatDateTime } from '@/lib/utils/datetime';
import type { ScanHistoryEntry } from '@/lib/tools/types';

function entryStatusBadge(status: ScanHistoryEntry['status']) {
  if (status === 'success') {
    return <StatusBadge status="pass" label="Success" icon={<Check size={11} aria-hidden="true" />} />;
  }
  if (status === 'error') {
    return <StatusBadge status="fail" label="Error" icon={<XCircle size={11} aria-hidden="true" />} />;
  }
  return <StatusBadge status="warn" label="Warning" icon={<AlertTriangle size={11} aria-hidden="true" />} />;
}

export default function HistoryPage() {
  const { entries, removeEntry, clearHistory, loadFromStorage } = useHistoryStore();
  const [confirmClear, setConfirmClear] = useState(false);
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | ScanHistoryEntry['status']>('all');
  const confirmTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  useEffect(
    () => () => {
      if (confirmTimer.current) clearTimeout(confirmTimer.current);
    },
    [],
  );

  const cancelConfirm = () => {
    if (confirmTimer.current) {
      clearTimeout(confirmTimer.current);
      confirmTimer.current = null;
    }
    setConfirmClear(false);
  };

  const handleClear = () => {
    if (confirmClear) {
      clearHistory();
      cancelConfirm();
      return;
    }
    setConfirmClear(true);
    confirmTimer.current = setTimeout(() => {
      confirmTimer.current = null;
      setConfirmClear(false);
    }, 5000);
  };

  const filteredEntries = useMemo(() => {
    const normalizedQuery = query.trim().toLocaleLowerCase();
    return entries.filter((entry) => {
      if (statusFilter !== 'all' && entry.status !== statusFilter) return false;
      if (!normalizedQuery) return true;
      const tool = allToolMetadata.find((item) => item.id === entry.toolId);
      return [entry.toolName, entry.toolId, entry.input, entry.resultSummary, tool?.category]
        .filter(Boolean)
        .some((value) => value!.toLocaleLowerCase().includes(normalizedQuery));
    });
  }, [entries, query, statusFilter]);

  return (
    <div className="page-shell-tight space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><History size={24} className="text-cyber-cyan" aria-hidden="true" /> Scan History</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Review local execution traces, reopen tool panels, and clear stale results when needed.
          </p>
        </div>
        {entries.length > 0 && (
          <div aria-live="polite" className="flex items-center gap-2">
            {confirmClear && (
              <button type="button" onClick={cancelConfirm} className="btn-cyber btn-ghost btn-sm text-muted-foreground">
                Cancel
              </button>
            )}
            <button type="button" onClick={handleClear} className="btn-cyber btn-danger btn-sm">
              <Trash2 size={12} aria-hidden="true" /> {confirmClear ? 'Confirm clear all?' : 'Clear All'}
            </button>
          </div>
        )}
      </div>

      {entries.length === 0 ? (
        <StatePanel
          icon={<Clock size={24} />}
          title="No scan history"
          description="Run a tool to save local execution history here."
          action={<Link href="/workspaces" className="text-sm text-cyber-cyan hover:text-foreground">Browse workspaces</Link>}
        />
      ) : (
        <>
          <section aria-label="Filter scan history" className="glass-card flex flex-col gap-3 p-4 sm:flex-row sm:items-end">
            <div className="min-w-0 flex-1">
              <label htmlFor="history-search" className="mb-1 block text-xs font-medium text-muted-foreground">Search history</label>
              <input
                id="history-search"
                type="search"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search tool, input, or result"
                className="input-cyber w-full"
              />
            </div>
            <div className="sm:w-48">
              <label htmlFor="history-status" className="mb-1 block text-xs font-medium text-muted-foreground">Status</label>
              <select
                id="history-status"
                value={statusFilter}
                onChange={(event) => setStatusFilter(event.target.value as typeof statusFilter)}
                className="input-cyber w-full"
              >
                <option value="all">All statuses</option>
                <option value="success">Success</option>
                <option value="warning">Warning</option>
                <option value="error">Error</option>
              </select>
            </div>
            <p className="text-xs text-muted-foreground" aria-live="polite">
              {filteredEntries.length} of {entries.length} runs
            </p>
          </section>
          {filteredEntries.length === 0 ? (
            <StatePanel
              compact
              icon={<History size={24} />}
              title="No matching runs"
              description="Change or clear your search and status filters."
              action={(
                <button type="button" onClick={() => { setQuery(''); setStatusFilter('all'); }} className="text-sm text-cyber-cyan hover:text-foreground">
                  Clear filters
                </button>
              )}
            />
          ) : (
            <div className="space-y-2">
              {filteredEntries.map((entry, i) => {
                const tool = allToolMetadata.find((t) => t.id === entry.toolId);
                return (
                  <motion.div
                    key={entry.id}
                    initial={{ opacity: 0, y: 10 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: Math.min(i * 0.03, 0.3) }}
                    className="glass-card p-4"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        {entryStatusBadge(entry.status)}
                        <span className="font-medium text-sm">{entry.toolName}</span>
                        <span className="badge badge-cyan text-xs">{tool?.category || 'unknown'}</span>
                      </div>
                      <p className="mt-2 truncate text-sm text-muted-foreground">{entry.input}</p>
                      <p className="mt-1 rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] px-3 py-2 text-sm text-muted-foreground">{entry.resultSummary}</p>
                      <div className="mt-3 flex flex-wrap items-center gap-2">
                        <span className="text-xs text-muted-foreground">{formatDateTime(entry.createdAt, 'Unknown time')}</span>
                        {tool && (
                          <Link href={getWorkspaceToolHref(tool)} className="btn-cyber btn-secondary btn-sm" title={`Open ${tool.name}`} aria-label={`Open ${tool.name}`}>
                            <ExternalLink size={12} aria-hidden="true" /> Open panel
                          </Link>
                        )}
                        <button type="button" onClick={() => removeEntry(entry.id)} className="btn-cyber btn-ghost btn-sm text-muted-foreground hover:text-cyber-red" title="Delete history entry" aria-label={`Delete history entry for ${entry.toolName}`}>
                          <Trash2 size={12} aria-hidden="true" /> Remove
                        </button>
                      </div>
                    </div>
                  </motion.div>
                );
              })}
            </div>
          )}
        </>
      )}
    </div>
  );
}
