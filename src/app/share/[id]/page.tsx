'use client';

import { useEffect, useMemo, useState } from 'react';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import { AlertTriangle, ArrowDown, CircleAlert, Download, Info, Lock, OctagonAlert, ShieldAlert } from 'lucide-react';
import { decryptShareEnvelope, isShareEnvelope, type ShareEnvelope } from '@/lib/security/share';
import type { ExportFinding } from '@/lib/reports/sarif';
import { findingCounts } from '@/lib/reports/export';
import { downloadTextFile } from '@/lib/utils/download';
import { formatDateTime } from '@/lib/utils/datetime';
import StatusBadge from '@/components/ui/StatusBadge';
import type { FindingSeverity } from '@/lib/tools/types';

interface SharePayload {
  title: string;
  target: string;
  generatedAt: string;
  findings: ExportFinding[];
  html: string;
  markdown: string;
}

const SEVERITY_ORDER: readonly FindingSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];

const SEVERITY_BADGE: Record<FindingSeverity, { status: 'fail' | 'warn' | 'info' | 'unknown'; icon: typeof OctagonAlert }> = {
  critical: { status: 'fail', icon: OctagonAlert },
  high: { status: 'fail', icon: AlertTriangle },
  medium: { status: 'warn', icon: CircleAlert },
  low: { status: 'info', icon: ArrowDown },
  info: { status: 'unknown', icon: Info },
};

function isSharePayload(value: unknown): value is SharePayload {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const candidate = value as Record<string, unknown>;
  return (
    typeof candidate.title === 'string' &&
    typeof candidate.target === 'string' &&
    typeof candidate.generatedAt === 'string' &&
    Array.isArray(candidate.findings) &&
    typeof candidate.html === 'string' &&
    typeof candidate.markdown === 'string'
  );
}

/**
 * Read-only public report view.
 *
 * The decryption key arrives in the URL fragment (`#key=`), which browsers never
 * transmit. The page fetches only the ciphertext from the server and decrypts
 * locally; nothing about the report is logged or re-uploaded.
 */
export default function SharedReportPage() {
  const params = useParams<{ id: string }>();
  const id = params?.id ?? '';
  const [payload, setPayload] = useState<SharePayload | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      if (!id) return;
      const hash = window.location.hash;
      const key = hash.startsWith('#key=') ? hash.slice(5).trim() : '';
      if (!key) {
        setError('This link is missing its decryption key. Copy the full link, including the #key= fragment.');
        setLoading(false);
        return;
      }
      try {
        const response = await fetch(`/api/share?id=${encodeURIComponent(id)}`, { cache: 'no-store' });
        const body = (await response.json()) as { envelope?: ShareEnvelope; message?: string };
        if (!response.ok || !body.envelope || !isShareEnvelope(body.envelope)) {
          throw new Error(body.message || 'This share link has expired or does not exist.');
        }
        const decrypted = await decryptShareEnvelope<unknown>(body.envelope, key);
        if (!isSharePayload(decrypted)) {
          throw new Error('Decrypted payload does not match the expected report format.');
        }
        if (!cancelled) setPayload(decrypted);
      } catch (loadError) {
        if (!cancelled) setError(loadError instanceof Error ? loadError.message : 'The report could not be opened.');
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [id]);

  const counts = useMemo(() => (payload ? findingCounts(payload.findings) : null), [payload]);

  return (
    <main className="mx-auto max-w-4xl px-4 py-10">
      <header className="mb-8 flex items-start justify-between gap-4">
        <div>
          <p className="app-section-label mb-2 flex items-center gap-2"><Lock size={13} aria-hidden="true" /> Encrypted share</p>
          <h1 className="text-2xl font-semibold tracking-tight">{payload?.title ?? 'Shared report'}</h1>
          {payload && (
            <p className="mt-2 break-all text-sm text-muted-foreground">
              {payload.target} · generated {formatDateTime(payload.generatedAt)}
            </p>
          )}
        </div>
        <Link href="/" className="text-sm text-cyber-cyan hover:text-foreground">CyberKit</Link>
      </header>

      {loading && <p className="text-sm text-muted-foreground" role="status">Decrypting report...</p>}

      {error && (
        <div role="alert" className="flex items-start gap-3 rounded-xl border border-status-fail/40 bg-status-fail/10 p-4 text-sm">
          <ShieldAlert size={18} className="mt-0.5 shrink-0 text-status-fail" aria-hidden="true" />
          <div>
            <p className="font-semibold text-status-fail">Cannot open this report</p>
            <p className="mt-1 text-muted-foreground">{error}</p>
          </div>
        </div>
      )}

      {payload && counts && (
        <>
          <div className="mb-6 grid grid-cols-2 gap-3 sm:grid-cols-5">
            {SEVERITY_ORDER.map((severity) => (
              <div key={severity} className="rounded-xl border border-border bg-surface p-3">
                <p className="text-xs capitalize text-muted-foreground">{severity}</p>
                <p className="mt-1 text-xl font-semibold">{counts[severity]}</p>
              </div>
            ))}
          </div>

          <div className="mb-6 flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => downloadTextFile(`${payload.title.replace(/[^a-z0-9]+/gi, '-')}.html`, payload.html, 'text/html')}
              className="btn-cyber btn-secondary btn-sm"
            >
              <Download size={14} aria-hidden="true" /> Download HTML
            </button>
            <button
              type="button"
              onClick={() => downloadTextFile(`${payload.title.replace(/[^a-z0-9]+/gi, '-')}.md`, payload.markdown, 'text/markdown')}
              className="btn-cyber btn-secondary btn-sm"
            >
              <Download size={14} aria-hidden="true" /> Download Markdown
            </button>
          </div>

          <div className="space-y-3">
            {payload.findings.map((finding, index) => {
              const badge = SEVERITY_BADGE[finding.severity] ?? SEVERITY_BADGE.info;
              const Icon = badge.icon;
              return (
                <article key={finding.fingerprint ?? `${finding.id}-${index}`} className="rounded-xl border border-border bg-surface p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusBadge
                      status={badge.status}
                      label={finding.severity.toUpperCase()}
                      icon={<Icon size={12} aria-hidden="true" />}
                    />
                    <h2 className="text-sm font-semibold">{finding.title}</h2>
                    <span className="ml-auto text-[11px] uppercase text-muted-foreground">{finding.triageStatus ?? 'open'}</span>
                  </div>
                  <p className="mt-2 text-xs text-muted-foreground">
                    Confidence {finding.confidence} · Source {finding.source}
                  </p>
                  <p className="mt-2 text-sm">{finding.evidence}</p>
                  <p className="mt-1 text-sm text-muted-foreground">Remediation: {finding.remediation}</p>
                </article>
              );
            })}
            {payload.findings.length === 0 && (
              <p className="text-sm text-muted-foreground">No live findings were included in this report.</p>
            )}
          </div>
        </>
      )}
    </main>
  );
}
