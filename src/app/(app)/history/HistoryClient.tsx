'use client';

import { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { History, Trash2, ExternalLink, Clock } from 'lucide-react';
import { useHistoryStore } from '@/lib/store';
import Link from 'next/link';
import { allToolMetadata } from '@/lib/tools/metadata';
import { getWorkspaceToolHref } from '@/lib/tools/workspace-navigation';
import StatePanel from '@/components/ui/StatePanel';
import { formatDateTime } from '@/lib/utils/datetime';

export default function HistoryPage() {
  const { entries, removeEntry, clearHistory, loadFromStorage } = useHistoryStore();
  const [confirmClear, setConfirmClear] = useState(false);
  const confirmTimer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => { loadFromStorage(); }, [loadFromStorage]);

  // A pending "confirm" must not outlive the user's attention.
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

  return (
    <div className="page-shell-tight space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold flex items-center gap-2"><History size={24} className="text-cyber-cyan" /> Scan History</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Review local execution traces, reopen tool panels, and clear stale results when needed.
          </p>
        </div>
        {entries.length > 0 && (
          <div aria-live="polite" className="flex items-center gap-2">
            {confirmClear && (
              <button onClick={cancelConfirm} className="btn-cyber btn-ghost btn-sm text-muted-foreground">
                Cancel
              </button>
            )}
            <button onClick={handleClear} className="btn-cyber btn-danger btn-sm">
              <Trash2 size={12} /> {confirmClear ? 'Confirm clear all?' : 'Clear All'}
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
        <div className="space-y-2">
          {entries.map((entry, i) => {
            const tool = allToolMetadata.find(t => t.id === entry.toolId);
            return (
              <motion.div
                key={entry.id}
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ delay: Math.min(i * 0.03, 0.3) }}
                className="glass-card p-4"
              >
                <div className="flex gap-4">
                  <div className={`mt-1 h-2.5 w-2.5 rounded-full shrink-0 ${entry.status === 'success' ? 'bg-status-pass' : entry.status === 'error' ? 'bg-status-fail' : 'bg-status-warn'}`} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-sm">{entry.toolName}</span>
                      <span className="badge badge-cyan text-xs">{tool?.category || 'unknown'}</span>
                    </div>
                    <p className="mt-2 truncate text-sm text-muted-foreground">{entry.input}</p>
                    <p className="mt-1 rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] px-3 py-2 text-sm text-muted-foreground">{entry.resultSummary}</p>
                    <div className="mt-3 flex flex-wrap items-center gap-2">
                      <span className="text-xs text-muted-foreground">{formatDateTime(entry.createdAt, 'Unknown time')}</span>
                      {tool && (
                        <Link href={getWorkspaceToolHref(tool)} className="btn-cyber btn-secondary btn-sm" title={`Open ${tool.name}`} aria-label={`Open ${tool.name}`}>
                          <ExternalLink size={12} /> Open panel
                        </Link>
                      )}
                      <button onClick={() => removeEntry(entry.id)} className="btn-cyber btn-ghost btn-sm text-muted-foreground hover:text-cyber-red" title="Delete history entry" aria-label={`Delete history entry for ${entry.toolName}`}>
                        <Trash2 size={12} /> Remove
                      </button>
                    </div>
                  </div>
                </div>
              </motion.div>
            );
          })}
        </div>
      )}
    </div>
  );
}
