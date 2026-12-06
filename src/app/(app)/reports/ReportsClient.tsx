'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Clock, Copy, Download, Eye, FileDown, FileText, Search, Trash2, X } from 'lucide-react';
import { useReportsStore } from '@/lib/store';
import { exportAuditToPDF } from '@/lib/utils/export';
import { downloadTextFile } from '@/lib/utils/download';
import StatePanel from '@/components/ui/StatePanel';
import type { SavedReport } from '@/lib/tools/types';
import { createSavedReportExport } from '@/lib/tools/result-model';
import { formatDateTime } from '@/lib/utils/datetime';

export default function ReportsPage() {
  const { reports, removeReport, clearReports, loadFromStorage } = useReportsStore();
  const [selectedReport, setSelectedReport] = useState<SavedReport | null>(null);
  const [targetFilter, setTargetFilter] = useState('');
  const [dateFilter, setDateFilter] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);
  const [status, setStatus] = useState('');
  const closePreviewRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    loadFromStorage();
  }, [loadFromStorage]);

  const openReport = (report: SavedReport) => {
    previousFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    setSelectedReport(report);
  };

  const closeReport = useCallback(() => {
    setSelectedReport(null);
    const prev = previousFocusRef.current;
    previousFocusRef.current = null;
    if (prev && prev.isConnected) {
      window.setTimeout(() => prev.focus(), 0);
    }
  }, []);

  useEffect(() => {
    if (!selectedReport) return;
    const focusTimer = window.setTimeout(() => closePreviewRef.current?.focus(), 0);
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') closeReport();
    };
    const trapFocus = (event: KeyboardEvent) => {
      if (event.key !== 'Tab') return;
      const focusable = dialogRef.current?.querySelectorAll<HTMLElement>(
        'button, a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
      );
      if (!focusable?.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', closeOnEscape);
    window.addEventListener('keydown', trapFocus);
    return () => {
      window.clearTimeout(focusTimer);
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', closeOnEscape);
      window.removeEventListener('keydown', trapFocus);
    };
  }, [closeReport, selectedReport]);

  const handleClear = () => {
    if (confirmClear) {
      clearReports();
      setConfirmClear(false);
      return;
    }
    setConfirmClear(true);
  };

  const filteredReports = useMemo(() => {
    return reports.filter((report) => {
      const targetMatches =
        !targetFilter.trim() ||
        report.target.toLowerCase().includes(targetFilter.toLowerCase()) ||
        report.title.toLowerCase().includes(targetFilter.toLowerCase());
      const dateMatches = !dateFilter || report.createdAt.startsWith(dateFilter);
      return targetMatches && dateMatches;
    });
  }, [dateFilter, reports, targetFilter]);

  const handleCopy = async (content: string) => {
    setStatus('');
    try {
      await navigator.clipboard.writeText(content);
      setStatus('Report copied to clipboard.');
    } catch {
      setStatus('Clipboard access was blocked. Use the Markdown or JSON download instead.');
    }
  };

  const handleExport = (report: SavedReport, format: 'markdown' | 'json' = report.format) => {
    setStatus('');
    try {
      const body = format === 'json' ? JSON.stringify(createSavedReportExport(report), null, 2) : report.content;
      downloadTextFile(
        `${report.title.replace(/\s+/g, '-').toLowerCase()}.${format === 'json' ? 'json' : 'md'}`,
        body,
        format === 'json' ? 'application/json' : 'text/markdown;charset=utf-8'
      );
    } catch (caught) {
      setStatus(caught instanceof Error ? caught.message : 'Export failed.');
    }
  };

  const handlePdf = async (report: SavedReport) => {
    setStatus('');
    try {
      await exportAuditToPDF(report.title, report.target, report.content);
    } catch (caught) {
      setStatus(caught instanceof Error ? caught.message : 'PDF export failed.');
    }
  };

  return (
    <div className="page-shell-tight space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-bold"><FileText size={24} className="text-cyber-cyan" aria-hidden="true" /> Saved Reports</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Review locally saved outputs, export clean artifacts, and reopen findings without rerunning a workflow.
          </p>
        </div>
        {reports.length > 0 && (
          <div aria-live="polite" className="flex items-center gap-2">
            {confirmClear && (
              <button type="button" onClick={() => setConfirmClear(false)} className="btn-cyber btn-ghost btn-sm text-muted-foreground">
                Cancel
              </button>
            )}
            <button type="button" onClick={handleClear} className="btn-cyber btn-danger btn-sm">
              <Trash2 size={12} aria-hidden="true" /> {confirmClear ? 'Confirm clear all?' : 'Clear All'}
            </button>
          </div>
        )}
      </div>

      {reports.length > 0 && (
        <div className="glass-card grid grid-cols-1 gap-3 p-4 sm:grid-cols-[1fr_auto]">
          <div className="relative">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <input
              value={targetFilter}
              onChange={(event) => setTargetFilter(event.target.value)}
              placeholder="Filter by target or report title..."
              className="input-cyber pl-9 py-2 text-sm"
              aria-label="Filter reports by target or title"
            />
          </div>
          <input
            type="date"
            value={dateFilter}
            onChange={(event) => setDateFilter(event.target.value)}
            className="input-cyber py-2 text-sm sm:w-44"
            aria-label="Filter by date"
          />
        </div>
      )}

      {status && (
        <p role="status" aria-live="polite" className="rounded-xl border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] px-3 py-2 text-xs text-muted-foreground">
          {status}
        </p>
      )}

      {reports.length === 0 ? (
        <StatePanel
          icon={<FileText size={24} />}
          title="No saved reports"
          description="Run a security audit to generate your first local report."
        />
      ) : filteredReports.length === 0 ? (
        <StatePanel
          compact
          icon={<Search size={24} />}
          title="No matching reports"
          description="Adjust your search or date filter to show saved reports."
        />
      ) : (
        <div className="space-y-3">
          {filteredReports.map((report, i) => (
            <motion.div key={report.id} initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} transition={{ delay: Math.min(i * 0.05, 0.25) }} className="glass-card p-5">
              <div className="mb-2 flex items-start justify-between gap-4">
                <div>
                  <h2 className="font-medium text-sm">{report.title}</h2>
                  <p className="text-xs text-muted-foreground mt-0.5">{report.target}</p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <Clock size={10} aria-hidden="true" />
                <span>{formatDateTime(report.createdAt)}</span>
                <span className="badge badge-cyan text-xs">{report.format}</span>
                <span>{report.toolsUsed.length} tool(s) used</span>
              </div>
              <pre className="mt-3 max-h-32 overflow-auto rounded-xl border border-border/70 bg-[color:var(--panel-subtle)] p-3 font-mono text-xs text-muted-foreground">
                {report.content.substring(0, 500)}{report.content.length > 500 ? '...' : ''}
              </pre>
              <div className="mt-4 flex flex-wrap gap-2">
                <button type="button" onClick={() => openReport(report)} className="btn-cyber btn-primary btn-sm" title="View report" aria-label={`View report ${report.title}`}><Eye size={12} aria-hidden="true" /> Open report</button>
                <button type="button" onClick={() => void handleCopy(report.content)} className="btn-cyber btn-secondary btn-sm" title="Copy report to clipboard" aria-label={`Copy report ${report.title} to clipboard`}><Copy size={12} aria-hidden="true" /> Copy</button>
                <button type="button" onClick={() => handleExport(report, 'markdown')} className="btn-cyber btn-secondary btn-sm" title="Download Markdown" aria-label={`Download ${report.title} as Markdown`}><Download size={12} aria-hidden="true" /> Markdown</button>
                <button type="button" onClick={() => handleExport(report, 'json')} className="btn-cyber btn-secondary btn-sm" title="Download JSON" aria-label={`Download ${report.title} as JSON`}>JSON</button>
                <button type="button" onClick={() => void handlePdf(report)} className="btn-cyber btn-secondary btn-sm text-cyber-cyan hover:bg-[color:var(--accent-soft)]" title="Export to PDF" aria-label={`Export ${report.title} to PDF`}><FileDown size={12} aria-hidden="true" /> PDF</button>
                <button type="button" onClick={() => removeReport(report.id)} className="btn-cyber btn-ghost btn-sm text-muted-foreground hover:text-cyber-red" title="Delete report" aria-label={`Delete report ${report.title}`}><Trash2 size={12} aria-hidden="true" /> Remove</button>
              </div>
            </motion.div>
          ))}
        </div>
      )}

      {selectedReport && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#050709]/80 p-4 backdrop-blur-md" onClick={closeReport}>
          <div ref={dialogRef} role="dialog" aria-modal="true" aria-labelledby="report-preview-title" className="glass-card flex max-h-[85vh] w-full max-w-3xl flex-col overflow-hidden border border-[color:var(--accent-border)] shadow-[0_30px_80px_rgba(0,0,0,0.45)]" onClick={(event) => event.stopPropagation()}>
            <div className="flex items-start justify-between gap-4 border-b border-border px-5 py-4">
              <div>
                <h2 id="report-preview-title" className="font-semibold text-sm">{selectedReport.title}</h2>
                <p className="text-xs text-muted-foreground mt-0.5 break-all">{selectedReport.target}</p>
              </div>
              <button type="button" ref={closePreviewRef} onClick={closeReport} className="btn-cyber btn-ghost btn-sm p-1" title="Close" aria-label="Close report preview">
                <X size={14} aria-hidden="true" />
              </button>
            </div>
            <pre className="overflow-y-auto whitespace-pre-wrap break-words bg-[color:var(--panel-subtle)] p-5 text-xs leading-relaxed text-muted-foreground">
              {selectedReport.content}
            </pre>
            <div className="flex flex-wrap justify-end gap-2 border-t border-border px-5 py-3">
              <button type="button" onClick={() => void handleCopy(selectedReport.content)} className="btn-cyber btn-secondary btn-sm"><Copy size={12} aria-hidden="true" /> Copy</button>
              <button type="button" onClick={() => handleExport(selectedReport, 'markdown')} className="btn-cyber btn-secondary btn-sm"><Download size={12} aria-hidden="true" /> Markdown</button>
              <button type="button" onClick={() => handleExport(selectedReport, 'json')} className="btn-cyber btn-secondary btn-sm">JSON</button>
              <button type="button" onClick={() => void handlePdf(selectedReport)} className="btn-cyber btn-primary btn-sm"><FileDown size={12} aria-hidden="true" /> PDF</button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
