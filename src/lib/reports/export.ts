import type { FindingSeverity } from '@/lib/tools/types';
import type { ExportFinding } from './sarif';
import { toSarif } from './sarif';
import type { TriageStatus } from '@/lib/triage';

const SEVERITY_ORDER: FindingSeverity[] = ['critical', 'high', 'medium', 'low', 'info'];

export interface RedactionOptions {
  /** Targets, hostnames, or other literal strings to mask. */
  targets: string[];
  replacement?: string;
}

function escapeRegExp(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Literal redaction.
 *
 * A report shared with a client or pasted into a ticket should not reveal which
 * internal host was assessed. Redaction is literal rather than heuristic: it
 * replaces the exact strings the analyst selected, so it cannot silently mangle
 * unrelated evidence.
 */
export function redactText(text: string, options: RedactionOptions): string {
  const replacement = options.replacement ?? '[redacted]';
  let output = text;
  const targets = [...new Set(options.targets.map((target) => target.trim()).filter((target) => target.length >= 3))]
    .sort((left, right) => right.length - left.length);
  for (const target of targets) {
    output = output.replace(new RegExp(escapeRegExp(target), 'gi'), replacement);
  }
  return output;
}

export function redactFinding(finding: ExportFinding, options: RedactionOptions): ExportFinding {
  return {
    ...finding,
    id: redactText(finding.id, options),
    target: finding.target ? redactText(finding.target, options) : finding.target,
    toolName: finding.toolName ? redactText(finding.toolName, options) : finding.toolName,
    title: redactText(finding.title, options),
    evidence: redactText(finding.evidence, options),
    remediation: redactText(finding.remediation, options),
    source: redactText(finding.source, options),
    references: finding.references.map((reference) => redactText(reference, options)),
    triageNote: finding.triageNote ? redactText(finding.triageNote, options) : finding.triageNote,
    triageOwner: finding.triageOwner ? redactText(finding.triageOwner, options) : finding.triageOwner,
  };
}

export function sortFindings(findings: ExportFinding[]): ExportFinding[] {
  return [...findings].sort(
    (left, right) =>
      SEVERITY_ORDER.indexOf(left.severity) - SEVERITY_ORDER.indexOf(right.severity) ||
      (left.target ?? '').localeCompare(right.target ?? '') ||
      left.title.localeCompare(right.title)
  );
}

export function findingCounts(findings: ExportFinding[]): Record<FindingSeverity, number> {
  const counts: Record<FindingSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}

function csvCell(value: string) {
  const normalized = value.replace(/\r?\n/g, ' ');
  // Neutralize spreadsheet formula injection (CWE-1236) when opened in Excel / Calc.
  const safe = /^[=+\-@\t\r]/.test(normalized) ? `'${normalized}` : normalized;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function findingsToCsv(findings: ExportFinding[]): string {
  const header = [
    'fingerprint',
    'severity',
    'confidence',
    'triage_status',
    'triage_owner',
    'triage_note',
    'title',
    'target',
    'tool',
    'evidence',
    'remediation',
    'source',
    'references',
  ];
  const rows = sortFindings(findings).map((finding) =>
    [
      finding.fingerprint ?? '',
      finding.severity,
      finding.confidence,
      finding.triageStatus ?? 'open',
      finding.triageOwner ?? '',
      finding.triageNote ?? '',
      finding.title,
      finding.target ?? '',
      finding.toolName ?? '',
      finding.evidence,
      finding.remediation,
      finding.source,
      finding.references.join(' '),
    ]
      .map(csvCell)
      .join(',')
  );
  return [header.join(','), ...rows].join('\r\n');
}

export function findingsToMarkdown(findings: ExportFinding[], title: string, generatedAt: string): string {
  const counts = findingCounts(findings);
  const lines: string[] = [
    `# ${title}`,
    '',
    `Generated: ${generatedAt}`,
    '',
    '## Severity summary',
    '',
    '| Severity | Count |',
    '| --- | --- |',
    ...SEVERITY_ORDER.map((severity) => `| ${severity} | ${counts[severity]} |`),
    '',
    '## Findings',
    '',
  ];
  if (findings.length === 0) lines.push('No findings matched the current filters.', '');
  for (const finding of sortFindings(findings)) {
    lines.push(`### [${finding.severity.toUpperCase()}] ${finding.title}`);
    lines.push('');
    if (finding.target) lines.push(`- Target: ${finding.target}`);
    if (finding.toolName) lines.push(`- Tool: ${finding.toolName}`);
    lines.push(`- Confidence: ${finding.confidence}`);
    lines.push(`- Triage: ${finding.triageStatus ?? 'open'}${finding.triageOwner ? ` (${finding.triageOwner})` : ''}`);
    if (finding.fingerprint) lines.push(`- Fingerprint: \`${finding.fingerprint}\``);
    lines.push(`- Evidence: ${finding.evidence}`);
    lines.push(`- Remediation: ${finding.remediation}`);
    if (finding.triageNote) lines.push(`- Note: ${finding.triageNote}`);
    if (finding.references.length) lines.push(`- References: ${finding.references.join(', ')}`);
    lines.push('');
  }
  return lines.join('\n');
}

function isSafeHttpUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}
function escapeHtml(value: string) {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const STATUS_COLORS: Record<TriageStatus, string> = {
  open: '#f87171',
  'accepted-risk': '#fbbf24',
  'false-positive': '#94a3b8',
  fixed: '#34d399',
};

const SEVERITY_COLORS: Record<FindingSeverity, string> = {
  critical: '#dc2626',
  high: '#ea580c',
  medium: '#d97706',
  low: '#2563eb',
  info: '#64748b',
};

export interface HtmlReportInput {
  title: string;
  target: string;
  generatedAt: string;
  findings: ExportFinding[];
  /** Optional free-form body, kept for reports assembled from Markdown. */
  body?: string;
}

/**
 * Standalone HTML report. No scripts, no external assets, no server: the file
 * opens from disk, survives email attachment, and prints to PDF reasonably.
 */
export function renderStandaloneHtml(input: HtmlReportInput): string {
  const counts = findingCounts(input.findings);
  const severityCards = SEVERITY_ORDER.map(
    (severity) =>
      `<div class="metric"><span class="dot" style="background:${SEVERITY_COLORS[severity]}"></span><b>${counts[severity]}</b><span>${severity}</span></div>`
  ).join('');

  const findingCards = sortFindings(input.findings)
    .map((finding) => {
      const triage = finding.triageStatus ?? 'open';
      const references = finding.references.length
        ? `<p class="meta"><strong>References:</strong> ${finding.references
            .map((reference) =>
              isSafeHttpUrl(reference)
                ? `<a href="${escapeHtml(reference)}" rel="noreferrer noopener" target="_blank">${escapeHtml(reference)}</a>`
                : `<span>${escapeHtml(reference)}</span>`
            )
            .join(' ')}</p>`
        : '';
      return `<article class="finding">
  <div class="finding-head">
    <span class="badge" style="background:${SEVERITY_COLORS[finding.severity]}">${escapeHtml(finding.severity)}</span>
    <h3>${escapeHtml(finding.title)}</h3>
    <span class="status" style="color:${STATUS_COLORS[triage]}">${escapeHtml(triage)}</span>
  </div>
  <p class="meta">${finding.target ? `<strong>Target:</strong> ${escapeHtml(finding.target)} · ` : ''}<strong>Confidence:</strong> ${escapeHtml(finding.confidence)}${
        finding.toolName ? ` · <strong>Tool:</strong> ${escapeHtml(finding.toolName)}` : ''
      }${finding.triageOwner ? ` · <strong>Owner:</strong> ${escapeHtml(finding.triageOwner)}` : ''}</p>
  <p><strong>Evidence:</strong> ${escapeHtml(finding.evidence)}</p>
  <p><strong>Remediation:</strong> ${escapeHtml(finding.remediation)}</p>
  ${finding.triageNote ? `<p class="meta"><strong>Note:</strong> ${escapeHtml(finding.triageNote)}</p>` : ''}
  ${references}
  ${finding.fingerprint ? `<p class="fingerprint">${escapeHtml(finding.fingerprint)}</p>` : ''}
</article>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(input.title)}</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; background: #f8fafc; color: #0f172a; font: 15px/1.6 ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
  header { background: #0b1220; color: #e2e8f0; padding: 40px 32px; border-bottom: 4px solid #22d3ee; }
  header h1 { margin: 0 0 8px; font-size: 26px; letter-spacing: -0.02em; }
  header p { margin: 0; color: #94a3b8; word-break: break-all; }
  main { max-width: 980px; margin: 0 auto; padding: 32px; }
  .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 12px; margin-bottom: 28px; }
  .metric { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 14px; display: flex; align-items: center; gap: 8px; }
  .metric b { font-size: 20px; }
  .metric span:last-child { color: #64748b; text-transform: capitalize; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }
  h2 { font-size: 18px; margin: 32px 0 14px; }
  .finding { background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 18px 20px; margin-bottom: 14px; break-inside: avoid; }
  .finding-head { display: flex; align-items: flex-start; gap: 10px; }
  .finding h3 { margin: 0; font-size: 15px; flex: 1; }
  .badge { color: #fff; border-radius: 999px; padding: 2px 9px; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }
  .status { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; }
  .meta { color: #64748b; font-size: 13px; }
  .fingerprint { margin: 0; color: #94a3b8; font: 11px ui-monospace, SFMono-Regular, Menlo, monospace; }
  .body { background: #fff; border: 1px solid #e2e8f0; border-radius: 14px; padding: 20px; white-space: pre-wrap; font-size: 13px; overflow-wrap: anywhere; }
  footer { max-width: 980px; margin: 0 auto; padding: 0 32px 40px; color: #64748b; font-size: 12px; }
  @media print { body { background: #fff; } header { background: #fff; color: #0f172a; border-bottom-color: #0f172a; } main { padding: 12px 0; } .finding { border-color: #cbd5e1; } }
</style>
</head>
<body>
<header>
  <h1>${escapeHtml(input.title)}</h1>
  <p>${escapeHtml(input.target)} · Generated ${escapeHtml(input.generatedAt)}</p>
</header>
<main>
  <div class="metrics">${severityCards}</div>
  <h2>Findings (${input.findings.length})</h2>
  ${findingCards || '<p class="meta">No findings matched the current filters.</p>'}
  ${input.body ? `<h2>Report body</h2><div class="body">${escapeHtml(input.body)}</div>` : ''}
</main>
<footer>
  Generated by CyberKit. Results reflect the state observed at scan time. Heuristic checks and third-party provider verdicts are indicative, not conclusive.
</footer>
</body>
</html>`;
}

export interface ExportBundleOptions extends HtmlReportInput {
  redaction?: RedactionOptions;
}

export interface ExportBundle {
  findings: ExportFinding[];
  markdown: string;
  html: string;
  csv: string;
  sarif: string;
}

/**
 * Produces every export format from one already-computed finding set. The
 * filter/redaction step happens once, so a shared CSV cannot disagree with the
 * HTML that was generated beside it.
 */
export function buildExportBundle(options: ExportBundleOptions): ExportBundle {
  const findings = options.redaction
    ? options.findings.map((finding) => redactFinding(finding, options.redaction!))
    : options.findings;
  const title = options.redaction ? redactText(options.title, options.redaction) : options.title;
  const target = options.redaction ? redactText(options.target, options.redaction) : options.target;
  const body = options.body && options.redaction ? redactText(options.body, options.redaction) : options.body;

  return {
    findings,
    markdown: findingsToMarkdown(findings, title, options.generatedAt),
    html: renderStandaloneHtml({ ...options, title, target, body, findings }),
    csv: findingsToCsv(findings),
    sarif: JSON.stringify(toSarif(findings, { defaultTarget: target }), null, 2),
  };
}
