'use client';

import { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  ArrowDown,
  Check,
  Circle,
  CircleAlert,
  FileDown,
  Globe,
  Info,
  OctagonAlert,
  Play,
  Shield,
  X,
} from 'lucide-react';
import { useReportsStore } from '@/lib/store';
import { exportAuditToPDF } from '@/lib/utils/export';
import StatusBadge from '@/components/ui/StatusBadge';
import FindingTriage from '@/components/audit/FindingTriage';
import AuditSharePanel from '@/components/audit/AuditSharePanel';
import {
  AuditPostureDetails,
  type CorsProbe,
  type DnsPosture,
  type ResourceInventory,
  type TlsPayload,
} from '@/components/audit/AuditPostureDetails';
import { AuditSnapshotDiff, type SnapshotDiff } from '@/components/audit/AuditSnapshotDiff';
import { useTriageStore } from '@/lib/triage';

function getErrorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'API connection failed. Please try again.';
}

interface ApiErrorPayload {
  errorCode?: string;
  message?: string;
  details?: string;
  retryable?: boolean;
  error?: string;
}

interface AuditCheck {
  name: string;
  status: 'pending' | 'running' | 'pass' | 'warn' | 'fail' | 'error';
  message: string;
  details?: string;
}

interface AuditFinding {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  confidence: 'high' | 'medium' | 'low';
  evidence: string;
  remediation: string;
  source: string;
  references: string[];
}

const severityDisplay = {
  critical: { rank: 0, tone: 'fail', icon: OctagonAlert },
  high: { rank: 1, tone: 'fail', icon: AlertTriangle },
  medium: { rank: 2, tone: 'warn', icon: CircleAlert },
  low: { rank: 3, tone: 'info', icon: ArrowDown },
  info: { rank: 4, tone: 'unknown', icon: Info },
} as const;

function FindingHeading({ finding }: { finding: AuditFinding }) {
  const { tone, icon: Icon } = severityDisplay[finding.severity];
  return (
    <div className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-2">
      <StatusBadge status={tone} label={finding.severity} icon={<Icon size={13} aria-hidden="true" />} className="gap-1 capitalize" />
      <h3 className="break-words text-sm font-semibold leading-5 text-foreground">{finding.title}</h3>
    </div>
  );
}

interface AuditComparison {
  scoreDelta: number | null;
  introducedCount: number;
  resolvedCount: number;
  regression: boolean;
  comparable?: boolean;
  target?: { baseline: string | null; current: string; matches: boolean | null };
  depth?: { baseline: string | null; current: 'standard' | 'deep'; matches: boolean | null };
  reason?: string | null;
  introduced?: Array<{ id: string; title?: string; severity?: string }>;
  resolved?: Array<{ id: string; title?: string }>;
}

interface AuditScoring {
  model: string;
  maxScore: number;
  documentedWeights: Record<string, number>;
}

interface RedirectHop {
  url: string;
  status: number;
  location?: string;
}

interface DeepChecks {
  thirdPartyScripts: string[];
  htmlBytes: number;
  sitemapValid: boolean;
}

interface SupportFiles {
  robots?: { status: number; found: boolean };
  securityTxt?: { status: number; found: boolean };
  sitemap?: { status: number; found: boolean };
  changePassword?: { status: number; found: boolean };
}

interface StandardsFile {
  key: string;
  url: string;
  status: number;
  found: boolean;
  valid: boolean | null;
}

interface BaselineSnapshot {
  score: number;
  hostname: string;
  scanDepth: 'standard' | 'deep';
  findings: Array<{ id: string }>;
  headers: Record<string, string>;
  redirectChain: RedirectHop[];
  tls: { protocol: string; cipher: string; validTo: string };
  resourceInventory: { origins: string[] };
  supportFiles: SupportFiles;
}

function scoreTone(score: number) {
  if (score >= 85) return 'strong';
  if (score >= 70) return 'watch';
  return 'risk';
}

const AUDIT_CHECK_LIST = [
  'URL Validation',
  'HTTPS Check',
  'SSL/TLS Certificate',
  'Content Security Policy (CSP)',
  'HSTS Check',
  'X-Frame-Options',
  'X-Content-Type-Options',
  'Referrer Policy',
  'CORS Policy Check',
  'Cookie Security Check',
  'robots.txt presence',
];

const DEEP_CHECK_NAMES = [
  'DNS Mail Posture (SPF/DMARC)',
  'TLS Certificate Details',
  'Resource Origin Inventory',
  'Standards Files',
];

export default function AuditPage() {
  const [url, setUrl] = useState('');
  const [running, setRunning] = useState(false);
  const [scanDepth, setScanDepth] = useState<'standard' | 'deep'>('deep');
  const [checks, setChecks] = useState<AuditCheck[]>([]);
  const [score, setScore] = useState<number | null>(null);
  const [grade, setGrade] = useState<string>('');
  const [errorMsg, setErrorMsg] = useState('');
  const [errorCode, setErrorCode] = useState('');
  const [errorRetryable, setErrorRetryable] = useState(false);
  const [auditReport, setAuditReport] = useState('');
  const [auditedTarget, setAuditedTarget] = useState('');
  const [findings, setFindings] = useState<AuditFinding[]>([]);
  const [severityFilter, setSeverityFilter] = useState<'all' | AuditFinding['severity']>('all');
  const [comparison, setComparison] = useState<AuditComparison | null>(null);
  const [scoring, setScoring] = useState<AuditScoring | null>(null);
  const [redirectChain, setRedirectChain] = useState<RedirectHop[]>([]);
  const [baseline, setBaseline] = useState<BaselineSnapshot | null>(null);
  const [deepChecks, setDeepChecks] = useState<DeepChecks | null>(null);
  const [supportFiles, setSupportFiles] = useState<SupportFiles | null>(null);
  const [dnsPosture, setDnsPosture] = useState<DnsPosture | null>(null);
  const [tlsPayload, setTlsPayload] = useState<TlsPayload | null>(null);
  const [resourceInventory, setResourceInventory] = useState<ResourceInventory | null>(null);
  const [snapshotDiff, setSnapshotDiff] = useState<SnapshotDiff | null>(null);
  const [standardsFiles, setStandardsFiles] = useState<StandardsFile[]>([]);
  const [corsProbes, setCorsProbes] = useState<CorsProbe[]>([]);
  const abortControllerRef = useRef<AbortController | null>(null);
  const { addReport } = useReportsStore();

  useEffect(() => {
    useTriageStore.getState().loadFromStorage();
    const initialUrl = new URLSearchParams(window.location.search).get('url');
    const rafId = initialUrl ? window.requestAnimationFrame(() => setUrl(initialUrl)) : null;
    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId);
      abortControllerRef.current?.abort();
    };
  }, []);

  const runAudit = async () => {
    if (!url.trim()) return;
    setErrorMsg('');
    setErrorCode('');
    setErrorRetryable(false);
    setScore(null);
    setGrade('');
    setChecks([]);
    setFindings([]);
    setSeverityFilter('all');
    setComparison(null);
    setScoring(null);
    setRedirectChain([]);
    setAuditReport('');
    setAuditedTarget('');
    setDeepChecks(null);
    setSupportFiles(null);
    setDnsPosture(null);
    setTlsPayload(null);
    setResourceInventory(null);
    setSnapshotDiff(null);
    setStandardsFiles([]);
    setCorsProbes([]);

    let targetUrl = url.trim();
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
      targetUrl = 'https://' + targetUrl;
    }

    setRunning(true);
    const expectedChecks = scanDepth === 'deep' ? [...AUDIT_CHECK_LIST, ...DEEP_CHECK_NAMES] : AUDIT_CHECK_LIST;
    setChecks(expectedChecks.map((name, index) => ({ name, status: index === 0 ? 'running' : 'pending', message: '' })));

    abortControllerRef.current?.abort();
    const controller = new AbortController();
    abortControllerRef.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), scanDepth === 'deep' ? 25_000 : 12_000);

    try {
      const response = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: targetUrl,
          baseline: baseline ?? undefined,
          scanDepth,
        }),
        signal: controller.signal,
      });

      const resData = (await response.json()) as ApiErrorPayload & {
        success?: boolean;
        checks?: AuditCheck[];
        score?: number;
        grade?: string;
        url?: string;
        hostname?: string;
        findings?: AuditFinding[];
        comparison?: AuditComparison | null;
        scoring?: AuditScoring;
        redirectChain?: RedirectHop[];
        scanDepth?: 'standard' | 'deep';
        deepChecks?: DeepChecks | null;
        supportFiles?: SupportFiles;
        headers?: Record<string, string>;
        tls?: TlsPayload;
        dnsPosture?: DnsPosture | null;
        resourceInventory?: ResourceInventory;
        snapshotDiff?: SnapshotDiff | null;
        standardsFiles?: StandardsFile[];
        corsProbes?: CorsProbe[];
      };

      if (!response.ok || !resData.success) {
        setErrorCode(resData.errorCode || `HTTP_${response.status}`);
        setErrorRetryable(resData.retryable ?? (response.status >= 500 || response.status === 429));
        throw new Error(resData.message || resData.error || 'Security audit request failed');
      }

      const realChecks: AuditCheck[] = resData.checks || [];
      const resolvedChecks = expectedChecks.map((name) => {
        const matchedReal = realChecks.find((rc) => rc.name === name);
        return matchedReal ?? {
          name,
          status: 'warn' as const,
          message: 'Metric absent',
          details: 'Could not obtain security metric detail.',
        };
      });
      setChecks(resolvedChecks);

      setScore(resData.score ?? 0);
      setGrade(resData.grade || 'F');
      setFindings([...(resData.findings || [])].sort((a, b) => severityDisplay[a.severity].rank - severityDisplay[b.severity].rank));
      setComparison(resData.comparison ?? null);
      setScoring(resData.scoring ?? null);
      setRedirectChain(resData.redirectChain || []);
      setDeepChecks(resData.deepChecks ?? null);
      setSupportFiles(resData.supportFiles ?? null);
      setDnsPosture(resData.dnsPosture ?? null);
      setTlsPayload(resData.tls ?? null);
      setResourceInventory(resData.resourceInventory ?? null);
      setSnapshotDiff(resData.snapshotDiff ?? null);
      setStandardsFiles(resData.standardsFiles ?? []);
      setCorsProbes(resData.corsProbes ?? []);
      setBaseline({
        score: resData.score ?? 0,
        hostname: resData.hostname || '',
        scanDepth: resData.scanDepth === 'deep' ? 'deep' : 'standard',
        findings: (resData.findings || []).map((finding) => ({ id: finding.id })),
        headers: resData.headers ?? {},
        redirectChain: resData.redirectChain || [],
        tls: {
          protocol: resData.tls?.protocol || '',
          cipher: resData.tls?.cipher?.name || resData.tls?.cipher?.standardName || '',
          validTo: resData.tls?.validTo || '',
        },
        resourceInventory: { origins: resData.resourceInventory?.origins ?? [] },
        supportFiles: resData.supportFiles ?? {},
      });

      const passedCount = realChecks.filter((c) => c.status === 'pass').length;
      const warnCount = realChecks.filter((c) => c.status === 'warn').length;
      const failedCount = realChecks.filter((c) => c.status === 'fail' || c.status === 'error').length;

      const reportContent = `# Website Security Audit Report

**Audit Target:** ${resData.url || targetUrl}
**Scan Timestamp:** ${new Date().toUTCString()}
**Overall Security Score:** ${resData.score ?? 0}/100 (Grade ${resData.grade || 'F'})

---

## Executive Summary
This vulnerability audit was generated by CyberKit Security. The scan evaluated active server protocols, TLS properties, and HTTP response headers to gauge exposure to XSS, Clickjacking, and Session Hijacking.

* **Passed Verifications**: ${passedCount}
* **Warnings / Recommendations**: ${warnCount}
* **Vulnerabilities / Failures**: ${failedCount}
* **Scan Depth**: ${resData.scanDepth === 'deep' ? 'Deep (passive HTML, CSP, TLS expiry, CORS reflection, standards files)' : 'Standard'}
* **Scoring Model**: ${resData.scoring?.model || 'weighted-subtractive-v1'}

---

## Detailed Security Findings

${realChecks
  .map(
    (c) => `### [${c.status.toUpperCase()}] ${c.name}
* **Status**: ${c.status === 'pass' ? 'SAFE' : c.status === 'fail' ? 'FAIL' : 'WARNING'}
* **Details**: ${c.message}
${c.details ? `* **Technical context**: *${c.details}*` : ''}
`
  )
  .join('\n')}

## Weighted Findings

${(resData.findings || [])
  .map(
    (finding) => `### [${finding.severity.toUpperCase()} / ${finding.confidence.toUpperCase()}] ${finding.title}
* **Evidence**: ${finding.evidence}
* **Remediation**: ${finding.remediation}
* **Source**: ${finding.source}
* **References**: ${(finding.references || []).join(', ') || 'N/A'}
`
  )
  .join('\n') || 'No weighted findings were generated.'}

---
*Disclaimer: This report was compiled by automated checks. Validate changes in staging before pushing to production.*`;

      addReport({
        title: `Audit: ${resData.hostname || targetUrl}`,
        target: targetUrl,
        content: reportContent,
        format: 'markdown',
        toolsUsed: expectedChecks,
      });

      setAuditReport(reportContent);
      setAuditedTarget(resData.url || targetUrl);
    } catch (err: unknown) {
      if (err instanceof DOMException && err.name === 'AbortError') {
        setErrorCode('CLIENT_TIMEOUT');
        setErrorRetryable(true);
        setErrorMsg(`Audit request timed out after ${scanDepth === 'deep' ? 25 : 12} seconds.`);
      } else {
        setErrorMsg(getErrorMessage(err));
      }
      setChecks((current) =>
        current.length
          ? current.map((check) =>
              check.status === 'pending' || check.status === 'running'
                ? {
                    ...check,
                    status: 'error',
                    message: 'Audit step did not complete.',
                    details: 'Retry the audit or verify that the target is reachable.',
                  }
                : check
            )
          : []
      );
    } finally {
      window.clearTimeout(timeoutId);
      if (abortControllerRef.current === controller) {
        abortControllerRef.current = null;
      }
      setRunning(false);
    }
  };

  const statusIcon = (status: AuditCheck['status']) => {
    switch (status) {
      case 'pass':
        return <Check size={16} className="text-status-pass" aria-hidden="true" />;
      case 'error':
      case 'fail':
        return <X size={16} className="text-status-fail" aria-hidden="true" />;
      case 'warn':
        return <AlertTriangle size={16} className="text-status-warn" aria-hidden="true" />;
      case 'running':
        return (
          <div className="w-4 h-4 border-2 border-cyber-cyan border-t-transparent rounded-full motion-safe:animate-spin" aria-hidden="true" />
        );
      default:
        return <Circle size={16} className="text-muted-foreground" aria-hidden="true" />;
    }
  };

  const passedCount = checks.filter((c) => c.status === 'pass').length;
  const warnCount = checks.filter((c) => c.status === 'warn').length;
  const failedCount = checks.filter((c) => c.status === 'fail' || c.status === 'error').length;
  const topFindings = findings.slice(0, 3);
  const filteredFindings = severityFilter === 'all' ? findings : findings.filter((f) => f.severity === severityFilter);
  const currentTone = score !== null ? scoreTone(score) : null;

  return (
    <div className="page-shell-tight max-w-5xl space-y-6">
      <motion.header initial={{ opacity: 0, y: 10 }} animate={{ opacity: 1, y: 0 }} className="audit-hero">
        <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-2xl border border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] text-cyber-cyan">
          <Shield size={24} aria-hidden="true" />
        </div>
        <div>
          <p className="app-section-label mb-2">External posture</p>
          <h1 className="text-3xl font-bold tracking-tight">Website Security Audit</h1>
          <p className="mt-2 max-w-3xl text-sm leading-6 text-muted-foreground">
            Evaluate transport security, response headers, policy coverage, and obvious exposure in one bounded workflow.
          </p>
        </div>
      </motion.header>

      <div className="glass-card p-6">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div>
            <p className="text-sm font-semibold text-foreground">Scan depth</p>
            <p className="mt-1 text-xs text-muted-foreground">Deep mode adds passive HTML, CSP, TLS expiry, CORS, and standards-file analysis.</p>
          </div>
          <div className="tab-bar" role="radiogroup" aria-label="Scan depth">
            <button type="button" role="radio" aria-checked={scanDepth === 'standard'} onClick={() => setScanDepth('standard')} className={`tab-item ${scanDepth === 'standard' ? 'active' : ''}`}>Standard</button>
            <button type="button" role="radio" aria-checked={scanDepth === 'deep'} onClick={() => setScanDepth('deep')} className={`tab-item ${scanDepth === 'deep' ? 'active' : ''}`}>Deep scan</button>
          </div>
        </div>
        <form
          className="flex flex-col gap-4 sm:flex-row"
          onSubmit={(event) => {
            event.preventDefault();
            if (!running && url.trim()) void runAudit();
          }}
        >
          <div className="relative flex-1">
            <Globe size={18} className="absolute left-4 top-1/2 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="e.g. google.com or https://github.com"
              className="input-cyber pl-12 pr-4 py-3 text-sm"
              disabled={running}
              aria-label="Target website URL to audit"
              aria-busy={running}
            />
          </div>
          <button
            type="submit"
            disabled={running || !url.trim()}
            className="btn-cyber btn-primary px-6 py-3 text-sm disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {running ? (
              <>
                <span className="w-4 h-4 border-2 border-current border-t-transparent rounded-full motion-safe:animate-spin" aria-hidden="true" />
                Auditing...
              </>
            ) : (
              <>
                <Play size={16} fill="currentColor" aria-hidden="true" />
                Start Security Audit
              </>
            )}
          </button>
        </form>

        <div className="mt-5 grid gap-3 border-t border-border/70 pt-5 sm:grid-cols-3">
          <div className="audit-assurance"><strong>Bounded redirects</strong><span>Public HTTP(S) targets only</span></div>
          <div className="audit-assurance"><strong>Session baseline</strong><span>Compare against the last run</span></div>
          <div className="audit-assurance"><strong>Actionable output</strong><span>Evidence and remediation steps</span></div>
        </div>

        {errorMsg && (
          <div role="alert" className="mt-4 p-3 bg-status-fail/10 border border-status-fail/20 text-status-fail text-xs rounded-lg flex flex-col sm:flex-row sm:items-center gap-3 justify-between">
            <div>
              <div className="font-semibold">{errorMsg}</div>
              {errorCode && <div className="mt-1 text-xs font-mono text-status-fail/80">{errorCode}</div>}
            </div>
            {errorRetryable && (
              <button
                type="button"
                onClick={() => void runAudit()}
                disabled={running}
                className="btn-cyber btn-danger btn-sm self-start sm:self-center"
              >
                Retry
              </button>
            )}
          </div>
        )}
      </div>

      {score !== null && (
        <motion.section
          initial={{ opacity: 0, scale: 0.95 }}
          animate={{ opacity: 1, scale: 1 }}
          className="glass-card p-6 space-y-6"
          aria-live="polite"
        >
          <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <span className={`badge ${currentTone === 'strong' ? 'badge-green' : currentTone === 'watch' ? 'badge-amber' : 'badge-red'}`}>
                  {currentTone === 'strong' ? 'Strong baseline' : currentTone === 'watch' ? 'Needs review' : 'Immediate attention'}
                </span>
                <span className="text-sm text-muted-foreground">Grade {grade}</span>
              </div>
              <div>
                <h2 className="text-xl font-semibold text-foreground">Security summary</h2>
                <p className="mt-1 max-w-2xl text-sm leading-6 text-muted-foreground">
                  Start with the failures and warnings first. The checklist and raw evidence below provide the technical detail for follow-up work.
                </p>
              </div>
              <div className="flex flex-wrap gap-3 text-sm">
                <span className="rounded-lg border border-status-pass/20 bg-status-pass/10 px-3 py-2 text-status-pass">{passedCount} passed</span>
                <span className="rounded-lg border border-status-warn/20 bg-status-warn/10 px-3 py-2 text-status-warn">{warnCount} warnings</span>
                <span className="rounded-lg border border-status-fail/20 bg-status-fail/10 px-3 py-2 text-status-fail">{failedCount} failed</span>
              </div>
            </div>

            <div className="flex items-center gap-6 self-start rounded-2xl border border-border bg-black/10 px-5 py-4">
              <div className="relative flex items-center justify-center">
                <svg className="h-24 w-24 -rotate-90 transform" aria-hidden="true">
                  <circle cx="48" cy="48" r="40" className="stroke-muted fill-none" strokeWidth="6" />
                  <circle
                    cx="48"
                    cy="48"
                    r="40"
                    className={`fill-none transition-all duration-700 ${
                      grade === 'A' || grade === 'B'
                        ? 'stroke-status-pass'
                        : grade === 'C'
                          ? 'stroke-status-warn'
                          : 'stroke-status-fail'
                    }`}
                    strokeWidth="6"
                    strokeDasharray="251.2"
                    strokeDashoffset={251.2 - (251.2 * score) / 100}
                  />
                </svg>
                <div className="absolute flex flex-col items-center">
                  <span className="text-2xl font-bold text-foreground">{score}</span>
                  <span className="text-xs text-muted-foreground">score</span>
                </div>
              </div>

              <div className="space-y-3">
                <div
                  className={`flex h-16 w-16 items-center justify-center rounded-2xl border-2 text-3xl font-extrabold font-mono ${
                    grade === 'A' || grade === 'B'
                      ? 'border-status-pass bg-status-pass/10 text-status-pass'
                      : grade === 'C'
                        ? 'border-status-warn bg-status-warn/10 text-status-warn'
                        : 'border-status-fail bg-status-fail/10 text-status-fail'
                  }`}
                >
                  {grade}
                </div>
                <button
                  type="button"
                  onClick={async () => {
                    const rawTarget = auditedTarget || url.trim();
                    const targetUrl =
                      rawTarget.startsWith('http://') || rawTarget.startsWith('https://')
                        ? rawTarget
                        : `https://${rawTarget}`;
                    try {
                      const host = new URL(targetUrl).hostname;
                      await exportAuditToPDF(`Audit: ${host}`, targetUrl, auditReport);
                    } catch (pdfError) {
                      setErrorMsg(pdfError instanceof Error ? pdfError.message : 'PDF export failed.');
                    }
                  }}
                  className="btn-cyber btn-secondary btn-sm w-full"
                >
                  <FileDown size={14} aria-hidden="true" /> Export PDF
                </button>
              </div>
            </div>
          </div>

          {topFindings.length > 0 && (
            <div className="grid gap-3 lg:grid-cols-3">
              {topFindings.map((finding) => (
                <div key={finding.id} className="rounded-xl border border-border bg-black/10 p-4">
                  <FindingHeading finding={finding} />
                  <p className="mt-2 text-sm leading-6 text-muted-foreground">{finding.evidence}</p>
                  <p className="mt-2 text-sm text-foreground">Next step: {finding.remediation}</p>
                </div>
              ))}
            </div>
          )}
        </motion.section>
      )}

      {deepChecks && (
        <section className="glass-card p-6" aria-labelledby="deep-scan-heading">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <p className="app-section-label mb-2">Passive deep inspection</p>
              <h2 id="deep-scan-heading" className="text-lg font-semibold text-foreground">Deep scan coverage</h2>
              <p className="mt-1 text-xs text-muted-foreground">Additional analysis stays within the submitted origin and does not probe ports or brute-force paths.</p>
            </div>
            <span className="badge badge-purple">Deep mode</span>
          </div>
          <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-border bg-black/10 p-4"><p className="text-xs text-muted-foreground">HTML inspected</p><p className="mt-1 font-mono text-lg font-semibold">{deepChecks.htmlBytes.toLocaleString()} B</p></div>
            <div className="rounded-xl border border-border bg-black/10 p-4"><p className="text-xs text-muted-foreground">Third-party scripts</p><p className="mt-1 font-mono text-lg font-semibold">{deepChecks.thirdPartyScripts.length}</p></div>
            <div className="rounded-xl border border-border bg-black/10 p-4"><p className="text-xs text-muted-foreground">Sitemap</p><p className="mt-1 text-sm font-semibold">{supportFiles?.sitemap?.found ? (deepChecks.sitemapValid ? 'Valid signal' : 'Needs review') : 'Not found'}</p></div>
            <div className="rounded-xl border border-border bg-black/10 p-4"><p className="text-xs text-muted-foreground">Change password</p><p className="mt-1 text-sm font-semibold">{supportFiles?.changePassword?.found ? 'Published' : 'Not found'}</p></div>
          </div>
          {deepChecks.thirdPartyScripts.length > 0 && (
            <div className="mt-4 rounded-xl border border-border bg-black/10 p-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">External JavaScript inventory</p>
              <div className="mt-2 space-y-1">
                {deepChecks.thirdPartyScripts.map((src) => <p key={src} className="break-all font-mono text-xs text-foreground">{src}</p>)}
              </div>
            </div>
          )}
          {standardsFiles.length > 0 && (
            <div className="mt-4 rounded-xl border border-border bg-black/10 p-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Optional standards files</p>
              <dl className="mt-2 space-y-2 text-sm">
                {standardsFiles.map((entry) => (
                  <div key={entry.key} className="flex items-start justify-between gap-3">
                    <dt className="font-mono text-xs text-muted-foreground">{entry.key}</dt>
                    <dd className={`text-right text-xs font-semibold ${entry.found ? (entry.valid === false ? 'text-status-warn' : 'text-status-pass') : 'text-muted-foreground'}`}>
                      {entry.found ? `HTTP ${entry.status}${entry.valid === false ? ' · invalid JSON' : entry.valid ? ' · parsed' : ''}` : `absent (${entry.status || 'error'})`}
                    </dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </section>
      )}

      <AuditPostureDetails
        dnsPosture={dnsPosture}
        tlsPayload={tlsPayload}
        resourceInventory={resourceInventory}
        corsProbes={corsProbes}
      />

      {snapshotDiff && <AuditSnapshotDiff snapshotDiff={snapshotDiff} />}

      {comparison && (
        <div className="glass-card p-6 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-lg font-semibold text-foreground">Baseline Comparison</h2>
            <div className="flex items-center gap-2">
              {!comparison.comparable && (
                <span className="rounded border border-border bg-surface px-2 py-1 text-xs font-medium uppercase text-muted-foreground">Not comparable</span>
              )}
              <span
                className={`text-xs font-medium uppercase px-2 py-1 rounded border ${
                  !comparison.comparable || comparison.regression
                    ? 'bg-status-fail/5 border-status-fail/20 text-status-fail'
                    : 'bg-status-pass/5 border-status-pass/20 text-status-pass'
                }`}
              >
                {!comparison.comparable ? 'Check inputs' : comparison.regression ? 'Regression' : 'No Regression'}
              </span>
            </div>
          </div>
          {comparison.comparable === false && comparison.reason && (
            <p className="rounded-lg border border-border bg-surface px-3 py-2 text-xs text-muted-foreground">{comparison.reason}</p>
          )}
          <div className="grid gap-3 sm:grid-cols-3 text-sm">
            <div className="rounded-lg border border-border bg-surface p-3">
              <div className="text-sm text-muted-foreground">Score Delta</div>
              <div className={`${comparison.scoreDelta !== null && comparison.scoreDelta < 0 ? 'text-status-fail' : 'text-status-pass'} font-semibold`}>
                {comparison.scoreDelta === null ? 'n/a' : `${comparison.scoreDelta >= 0 ? '+' : ''}${comparison.scoreDelta}`}
              </div>
            </div>
            <div className="rounded-lg border border-border bg-surface p-3">
              <div className="text-sm text-muted-foreground">Introduced</div>
              <div className="font-semibold text-foreground">{comparison.introducedCount}</div>
            </div>
            <div className="rounded-lg border border-border bg-surface p-3">
              <div className="text-sm text-muted-foreground">Resolved</div>
              <div className="font-semibold text-foreground">{comparison.resolvedCount}</div>
            </div>
          </div>
          {comparison.introduced && comparison.introduced.length > 0 && (
            <div className="rounded-xl border border-status-fail/20 bg-status-fail/5 p-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-status-fail">
                Introduced since baseline
              </p>
              <ul className="mt-2 space-y-1.5 text-xs">
                {comparison.introduced.map((item) => (
                  <li key={item.id} className="flex flex-wrap items-center gap-2 text-foreground">
                    {item.severity && (
                      <span className="rounded border border-status-fail/30 bg-status-fail/10 px-1.5 py-0.5 font-mono uppercase text-[11px] text-status-fail">
                        {item.severity}
                      </span>
                    )}
                    <span>{item.title || item.id}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {comparison.resolved && comparison.resolved.length > 0 && (
            <div className="rounded-xl border border-status-pass/20 bg-status-pass/5 p-4">
              <p className="text-xs font-semibold uppercase tracking-wider text-status-pass">
                Resolved since baseline
              </p>
              <ul className="mt-2 space-y-1 text-xs text-muted-foreground">
                {comparison.resolved.map((item) => (
                  <li key={item.id}>{item.title || item.id}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {scoring && (
        <div className="glass-card p-6 space-y-4">
          <div>
            <h2 className="text-lg font-semibold text-foreground">Weighted Scoring</h2>
            <p className="text-xs text-muted-foreground mt-1">
              Model <code className="rounded bg-surface px-1.5 py-0.5 font-mono text-foreground">{scoring.model}</code> with a maximum score of {scoring.maxScore}. Missing or unsafe controls deduct the documented weight below.
            </p>
          </div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {Object.entries(scoring.documentedWeights).map(([key, value]) => (
              <div key={key} className="rounded-lg border border-border bg-surface px-3 py-2 text-sm flex items-center justify-between gap-3">
                <span className="text-muted-foreground">{key}</span>
                <span className="font-mono text-foreground">{value}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {checks.length > 0 && (
        <div className="glass-card overflow-hidden divide-y divide-border">
          <div className="bg-surface px-6 py-4 flex items-center justify-between border-b border-border">
            <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">Diagnostic Checklist</span>
            <span className="text-sm text-muted-foreground">
              {checks.filter((c) => c.status !== 'pending' && c.status !== 'running').length} / {checks.length} complete
            </span>
          </div>

          {running && (
            <div role="status" className="flex items-center gap-3 bg-surface px-4 py-3 text-sm font-medium text-cyber-cyan sm:px-6">
              {statusIcon('running')} Waiting for audit results
            </div>
          )}
          {checks.map((check) => (
            <div key={check.name} className="flex items-start gap-3 px-4 py-3 sm:px-6">
              <div className="mt-1 flex-shrink-0">{statusIcon(check.status)}</div>
              <div className="flex-1 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-foreground">{check.name}</span>
                  <StatusBadge
                    status={check.status === 'running' ? 'info' : check.status === 'error' ? 'fail' : check.status}
                    label={check.status === 'pending' ? 'Queued' : check.status}
                    className="capitalize"
                  />
                </div>
                {check.message && <p className="text-sm text-muted-foreground mt-0.5">{check.message}</p>}
                {check.details && (
                  <p className="text-xs font-mono text-muted-foreground mt-1 pl-2 border-l border-border">
                    {check.details}
                  </p>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      {findings.length > 0 && (
        <div className="glass-card overflow-hidden divide-y divide-border">
          <div className="bg-surface px-6 py-4 border-b border-border flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-foreground">Findings &amp; Evidence</h2>
              <p className="text-xs text-muted-foreground mt-1">
                Findings include severity, confidence, evidence, remediation, and reference material from the audit engine.
              </p>
            </div>
            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Filter findings by severity">
              {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((level) => {
                const count = level === 'all' ? findings.length : findings.filter((f) => f.severity === level).length;
                if (level !== 'all' && count === 0) return null;
                const active = severityFilter === level;
                return (
                  <button
                    key={level}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setSeverityFilter(level)}
                    className={`rounded-full border px-2.5 py-1 text-xs capitalize transition-colors ${
                      active
                        ? 'border-[color:var(--accent-border)] bg-[color:var(--accent-soft)] text-foreground'
                        : 'border-border bg-background text-muted-foreground hover:text-foreground'
                    }`}
                  >
                    {level} ({count})
                  </button>
                );
              })}
            </div>
          </div>
          {filteredFindings.map((finding) => (
            <div key={finding.id} className="space-y-2 break-words px-4 py-4 sm:px-6">
              <FindingHeading finding={finding} />
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs leading-5 text-muted-foreground">
                <span>Confidence: {finding.confidence}</span>
                <span className="min-w-0">Source: {finding.source}</span>
              </div>
              <p className="text-sm text-muted-foreground">{finding.evidence}</p>
              <p className="text-sm text-foreground">Remediation: {finding.remediation}</p>
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground break-all">
                <span>References:</span>
                {finding.references.length > 0 ? (
                  finding.references.map((ref) =>
                    /^https?:\/\//i.test(ref) ? (
                      <a
                        key={ref}
                        href={ref}
                        target="_blank"
                        rel="noreferrer noopener"
                        className="text-cyber-cyan underline underline-offset-2 hover:text-foreground"
                      >
                        {ref}
                      </a>
                    ) : (
                      <span key={ref}>{ref}</span>
                    )
                  )
                ) : (
                  <span>N/A</span>
                )}
              </div>
              <FindingTriage finding={finding} target={auditedTarget || url.trim()} />
            </div>
          ))}
        </div>
      )}

      {score !== null && (
        <AuditSharePanel
          target={auditedTarget || url.trim()}
          title={`Audit: ${(() => {
            try {
              return new URL(auditedTarget.startsWith('http') ? auditedTarget : `https://${auditedTarget}`).hostname;
            } catch {
              return auditedTarget || url.trim();
            }
          })()}`}
          findings={findings}
          body={auditReport}
        />
      )}

      {(redirectChain.length > 0 || score !== null) && (
        <div className="glass-card p-6 space-y-4">
          <div>
            <h2 className="text-lg font-semibold text-foreground">Request Path</h2>
            <p className="text-xs text-muted-foreground mt-1">
              Only public HTTP(S) hops are followed. Redirect chains are capped and evaluated before the next request is sent.
            </p>
          </div>
          {redirectChain.length > 0 ? (
            <div className="space-y-2">
              {redirectChain.map((hop, index) => (
                <div key={`${hop.url}-${index}`} className="rounded-lg border border-border bg-surface p-3 text-sm">
                  <div className="font-mono text-foreground">{hop.status} {hop.url}</div>
                  {hop.location && <div className="text-muted-foreground mt-1">Location: {hop.location}</div>}
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">No redirect hops were recorded for this scan.</p>
          )}
        </div>
      )}
    </div>
  );
}
