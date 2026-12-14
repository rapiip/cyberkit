'use client';

import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from 'react';
import { Check, Copy, FileDown, Link2, Share2, Trash2 } from 'lucide-react';
import type { Finding } from '@/lib/tools/types';
import { useTriageStore, fingerprintFinding, isSuppressedStatus } from '@/lib/triage';
import { buildExportBundle, redactText, type ExportBundle } from '@/lib/reports/export';
import type { ExportFinding } from '@/lib/reports/sarif';
import { createShareEnvelope, shareUrl } from '@/lib/security/share';
import {
  forgetAuditShare,
  getAuditSharesSnapshot,
  getServerAuditSharesSnapshot,
  parseAuditShareRevocation,
  rememberAuditShare,
  subscribeAuditShares,
  type AuditShareRevocation,
} from '@/lib/store/audit-shares';
import { downloadTextFile } from '@/lib/utils/download';
import { formatDateTime } from '@/lib/utils/datetime';
import { useWatchlistStore } from '@/lib/watchlist/store';

interface AuditShareReport {
  target: string;
  title: string;
  findings: Finding[];
  body: string;
}

const EMPTY_REPORT: AuditShareReport = { target: '', title: '', findings: [], body: '' };

interface SharePayload {
  title: string;
  target: string;
  generatedAt: string;
  findings: ExportFinding[];
  html: string;
  markdown: string;
}

type ExportFormatId = 'html' | 'csv' | 'sarif' | 'markdown' | 'json';

const FORMATS: Array<{ id: ExportFormatId; label: string; mime: string; extension: string }> = [
  { id: 'html', label: 'HTML', mime: 'text/html', extension: 'html' },
  { id: 'csv', label: 'CSV', mime: 'text/csv', extension: 'csv' },
  { id: 'sarif', label: 'SARIF', mime: 'application/sarif+json', extension: 'sarif' },
  { id: 'markdown', label: 'Markdown', mime: 'text/markdown', extension: 'md' },
  { id: 'json', label: 'JSON', mime: 'application/json', extension: 'json' },
];

function slug(value: string) {
  return value.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]+/gi, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'audit';
}

/**
 * Export and share controls for one audit run.
 *
 * Export bundles are built lazily on demand so editing triage notes does not
 * re-serialize HTML/CSV/SARIF on every keystroke. Sharing encrypts in the
 * browser and uploads only ciphertext; the returned deleteToken enables
 * one-click link revocation.
 */
export default function AuditSharePanel({ report }: { report: AuditShareReport | null }) {
  const { target, title, findings, body } = report ?? EMPTY_REPORT;
  const { records, loaded, loadFromStorage } = useTriageStore();
  const savedShares = useSyncExternalStore(subscribeAuditShares, getAuditSharesSnapshot, getServerAuditSharesSnapshot);
  const [redactTarget, setRedactTarget] = useState(false);
  const [includeSuppressed, setIncludeSuppressed] = useState(false);
  const [shareStatus, setShareStatus] = useState<string | null>(null);
  const [shareLink, setShareLink] = useState<{ id: string; url: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [watchMessage, setWatchMessage] = useState<string | null>(null);
  const loadWatchlist = useWatchlistStore((state) => state.load);

  useEffect(() => {
    if (!loaded) loadFromStorage();
  }, [loaded, loadFromStorage]);

  const trackTarget = async () => {
    await loadWatchlist();
    const added = useWatchlistStore.getState().addTarget({ url: target, label: title });
    setWatchMessage(added ? 'Target added to the watchlist.' : 'This target is already tracked, or the URL is invalid.');
  };

  const exportFindings = useMemo<ExportFinding[]>(() => {
    return findings
      .map((finding) => {
        const fingerprint = fingerprintFinding({ target, finding });
        const record = records[fingerprint];
        return {
          ...finding,
          target,
          fingerprint,
          triageStatus: record?.status ?? 'open',
          triageNote: record?.note ?? '',
          triageOwner: record?.owner ?? '',
        };
      })
      .filter((finding) => includeSuppressed || !isSuppressedStatus(finding.triageStatus));
  }, [findings, records, target, includeSuppressed]);

  const getRedactionTargets = useCallback((): string[] => {
    if (!redactTarget) return [];
    const targets = [target];
    try {
      targets.push(new URL(target.startsWith('http') ? target : `https://${target}`).hostname);
    } catch {
      // Keep literal target only.
    }
    return targets;
  }, [redactTarget, target]);

  const buildBundleOnDemand = useCallback((): { bundle: ExportBundle; generatedAt: string; effectiveTitle: string } => {
    const generatedAt = new Date().toISOString();
    const redactionTargets = getRedactionTargets();
    const redaction = redactionTargets.length ? { targets: redactionTargets } : undefined;
    const effectiveTitle = redaction ? redactText(title, redaction) : title;
    const bundle = buildExportBundle({
      title: effectiveTitle,
      target,
      generatedAt,
      findings: exportFindings,
      body,
      redaction,
    });
    return { bundle, generatedAt, effectiveTitle };
  }, [body, exportFindings, getRedactionTargets, target, title]);

  const download = (format: (typeof FORMATS)[number]) => {
    const { bundle } = buildBundleOnDemand();
    const value = format.id === 'json'
      ? JSON.stringify(bundle.findings, null, 2)
      : bundle[format.id];
    const filename = redactTarget ? `redacted-audit.${format.extension}` : `${slug(title)}.${format.extension}`;
    downloadTextFile(filename, value, format.mime);
  };

  const copyLink = async (link: string) => {
    try {
      await navigator.clipboard.writeText(link);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  const createShare = async () => {
    setBusy(true);
    setShareStatus(null);
    setShareLink(null);
    setCopied(false);
    try {
      const { bundle, generatedAt, effectiveTitle } = buildBundleOnDemand();
      const payload: SharePayload = {
        title: effectiveTitle,
        target: redactTarget ? '[redacted]' : target,
        generatedAt,
        findings: bundle.findings,
        html: bundle.html,
        markdown: bundle.markdown,
      };
      const created = await createShareEnvelope(payload);
      const response = await fetch('/api/share', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ envelope: created.envelope }),
      });
      const result = (await response.json()) as {
        success?: boolean;
        id?: string;
        message?: string;
        expiresAt?: string;
      };
      if (!response.ok || !result.success || !result.id) {
        throw new Error(result.message || 'Share link could not be created.');
      }
      const link = shareUrl(window.location.origin, result.id, created.key);
      const revocation = parseAuditShareRevocation(result);
      const persisted = revocation ? rememberAuditShare(revocation) : false;
      const notice = !revocation
        ? ' Revocation details are unavailable.'
        : persisted ? '' : ' Revocation is available in this tab until it reloads. Browser storage is unavailable.';
      setShareLink({ id: result.id, url: link });
      setShareStatus(
        `Encrypted link ready. It expires ${revocation ? formatDateTime(revocation.expiresAt) : 'in 7 days'}.${notice}`
      );
      await copyLink(link);
    } catch (error) {
      setShareStatus(error instanceof Error ? error.message : 'Share link could not be created.');
    } finally {
      setBusy(false);
    }
  };

  const revokeShare = async ({ id, deleteToken }: AuditShareRevocation) => {
    setRevokingId(id);
    setShareStatus(null);
    try {
      const response = await fetch(`/api/share?id=${encodeURIComponent(id)}`, {
        method: 'DELETE',
        headers: { 'x-share-delete-token': deleteToken },
      });
      const result = (await response.json().catch(() => null)) as { success?: boolean; message?: string } | null;
      if (!response.ok || !result?.success) {
        throw new Error(result?.message || 'Could not revoke encrypted link. Try again.');
      }
      forgetAuditShare(id);
      setShareLink((current) => current?.id === id ? null : current);
      setShareStatus('Encrypted share link revoked and deleted from storage.');
    } catch (error) {
      setShareStatus(error instanceof Error ? error.message : 'Could not revoke encrypted link.');
    } finally {
      setRevokingId(null);
    }
  };

  if (!report && savedShares.length === 0 && !shareStatus && !shareLink) return null;

  return (
    <section className="glass-card p-6 space-y-4" aria-labelledby="export-share-heading">
      <div>
        <p className="app-section-label mb-2">Deliverables</p>
        <h2 id="export-share-heading" className="text-lg font-semibold text-foreground">
          {report ? 'Export and share' : 'Manage shared links'}
        </h2>
        {report && (
          <p className="mt-1 text-xs text-muted-foreground">
            {exportFindings.length} finding(s) included. Accepted risk, false positives, and fixed items are hidden unless you include them.
          </p>
        )}
      </div>

      {report && (
        <>
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <label className="flex cursor-pointer items-center gap-2">
              <input type="checkbox" checked={includeSuppressed} onChange={(event) => setIncludeSuppressed(event.target.checked)} />
              Include triaged findings
            </label>
            <label className="flex cursor-pointer items-center gap-2">
              <input type="checkbox" checked={redactTarget} onChange={(event) => setRedactTarget(event.target.checked)} />
              Redact target name
            </label>
          </div>

          <div className="flex flex-wrap gap-2">
            {FORMATS.map((format) => (
              <button
                key={format.id}
                type="button"
                onClick={() => download(format)}
                className="btn-cyber btn-secondary btn-sm"
              >
                <FileDown size={14} /> {format.label}
              </button>
            ))}
            <button type="button" onClick={createShare} disabled={busy} className="btn-cyber btn-primary btn-sm disabled:opacity-50">
              <Share2 size={14} /> {busy ? 'Encrypting...' : 'Create encrypted link'}
            </button>
            <button type="button" onClick={trackTarget} className="btn-cyber btn-secondary btn-sm">
              <Link2 size={14} /> Track target
            </button>
          </div>
        </>
      )}

      {shareStatus && <p className="text-xs text-muted-foreground" role="status">{shareStatus}</p>}
      {watchMessage && <p className="text-xs text-muted-foreground" role="status">{watchMessage}</p>}
      {shareLink && (
        <div className="rounded-xl border border-border bg-black/10 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Link2 size={14} className="shrink-0 text-cyber-cyan" />
            <p className="min-w-0 flex-1 break-all font-mono text-xs text-foreground">{shareLink.url}</p>
            <button type="button" onClick={() => void copyLink(shareLink.url)} className="btn-cyber btn-secondary btn-sm shrink-0">
              {copied ? <Check size={14} /> : <Copy size={14} />} {copied ? 'Copied' : 'Copy'}
            </button>
          </div>
          <p className="mt-2 text-[11px] text-muted-foreground">
            The decryption key is in the part of the URL after #, which is never sent to the server. Anyone with the full link can read the report until it expires or is revoked.
          </p>
        </div>
      )}
      {savedShares.length > 0 && (
        <div className="space-y-2">
          {report && <h3 className="text-sm font-semibold text-foreground">Manage shared links</h3>}
          <p className="text-xs text-muted-foreground">Match the ID to the part of your link after /share/.</p>
          <ul className="space-y-2" aria-label="Active shared links">
            {savedShares.map((share) => (
              <li key={share.id} className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border p-3">
                <div className="min-w-0">
                  <p className="break-all font-mono text-xs text-foreground">{share.id}</p>
                  <p className="mt-1 text-xs text-muted-foreground">Expires {formatDateTime(share.expiresAt)}</p>
                </div>
                <button
                  type="button"
                  onClick={() => void revokeShare(share)}
                  disabled={revokingId !== null}
                  aria-label={`Revoke link ${share.id}`}
                  className="btn-cyber btn-ghost btn-sm shrink-0 text-cyber-red disabled:opacity-50"
                >
                  <Trash2 size={14} aria-hidden="true" /> {revokingId === share.id ? 'Revoking...' : 'Revoke'}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}
