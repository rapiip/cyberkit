import type { Finding, ToolDefinition, ToolResultItem } from '../types';
import { LOCAL_ANALYSIS_MAX_FILE_BYTES, scanSecretsInText } from '@/lib/security/local-analysis';
import { asString, assertFiles, optionalString } from '../validation';

export const emailFormatTool: ToolDefinition = {
  id: 'email-format', slug: 'email-format', name: 'Email Format Checker', category: 'osint',
  description: 'Validate email address format and extract components. Check for common disposable email providers.',
  shortDescription: 'Validate and analyze email addresses',
  tags: ['email', 'validate', 'format', 'osint'], difficulty: 'beginner', executionType: 'client', isFeatured: false,
  inputs: [{ id: 'email', label: 'Email Address', type: 'text', placeholder: 'user@example.com', required: true }],
  execute: async (inputs) => {
    const email = asString(inputs.email, 'Email address', 320).trim();
    const [local = '', domain = '', ...extraParts] = email.split('@');
    const validLocal =
      local.length > 0 &&
      local.length <= 64 &&
      !local.startsWith('.') &&
      !local.endsWith('.') &&
      !local.includes('..') &&
      /^[a-zA-Z0-9_%+-]+(?:\.[a-zA-Z0-9_%+-]+)*$/.test(local);
    const domainLabels = domain.split('.');
    const validDomain =
      domainLabels.length >= 2 &&
      domainLabels.every((label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?$/.test(label)
      ) &&
      /^[a-zA-Z]{2,63}$/.test(domainLabels.at(-1) ?? '');
    const valid = extraParts.length === 0 && email.length <= 254 && validLocal && validDomain;
    const disposable = ['tempmail.com','throwaway.email','guerrillamail.com','mailinator.com','yopmail.com','10minutemail.com','trashmail.com'];
    const isDisposable = disposable.includes(domain?.toLowerCase());
    return {
      success: true, summary: valid ? `Valid email${isDisposable ? ' (disposable!)' : ''}` : 'Invalid format', data: { valid, local, domain, isDisposable },
      rawOutput: `Email: ${email}\nValid: ${valid}\nLocal: ${local}\nDomain: ${domain}\nDisposable: ${isDisposable}`,
      items: [
        { label: 'Format', value: valid ? 'Valid' : 'Invalid', status: valid ? 'pass' : 'fail' },
        { label: 'Local Part', value: local || 'N/A', status: 'info' },
        { label: 'Domain', value: domain || 'N/A', status: 'info' },
        { label: 'Disposable', value: isDisposable ? 'YES' : 'No', status: isDisposable ? 'warn' : 'pass' },
      ],
    };
  },
};

export const githubSecretTool: ToolDefinition = {
  id: 'github-secret', slug: 'github-secret', name: 'GitHub Secret Pattern Checker', category: 'osint',
  description: 'Scan pasted text or uploaded files for likely secrets using local, redacted pattern matching with entropy checks and false-positive controls.',
  shortDescription: 'Detect secrets in code and files',
  tags: ['github', 'secret', 'api-key', 'token', 'leak', 'security'], difficulty: 'intermediate', executionType: 'client', isFeatured: false,
  persistHistory: false,
  inputs: [
    { id: 'input', label: 'Code / Text', type: 'textarea', placeholder: 'Paste code to scan for secrets...' },
    { id: 'files', label: 'Files', type: 'file', helperText: 'Optional. Scan one or more local files without uploading them.', multiple: true },
    { id: 'allowlist', label: 'Allowlist Terms', type: 'textarea', placeholder: 'example-token\nfixture-secret', helperText: 'One term per line. Matching lines are skipped before reporting.' },
    { id: 'ignoreComments', label: 'Ignore comment lines', type: 'checkbox', defaultValue: true },
    { id: 'ignoreFixtures', label: 'Ignore test and fixture paths', type: 'checkbox', defaultValue: true },
    { id: 'minEntropy', label: 'Minimum entropy', type: 'number', defaultValue: 3.2, helperText: 'Raise this to reduce generic false positives.' },
  ],
  execute: async (inputs, context) => {
    const pasted = optionalString(inputs.input).trim();
    const files = Array.isArray(inputs.files) && inputs.files.length
      ? assertFiles(inputs.files, 'Files', LOCAL_ANALYSIS_MAX_FILE_BYTES)
      : [];
    if (!pasted && files.length === 0) {
      throw new Error('Provide pasted text or at least one file to scan.');
    }
    const allowlist = optionalString(inputs.allowlist)
      .split(/\r?\n/)
      .map((line) => line.trim().toLowerCase())
      .filter(Boolean);
    const parsedEntropy =
      inputs.minEntropy === '' || inputs.minEntropy === undefined || inputs.minEntropy === null
        ? 3.2
        : Number(inputs.minEntropy);
    const options = {
      allowlist,
      ignoreComments: Boolean(inputs.ignoreComments ?? true),
      ignoreTestFixtures: Boolean(inputs.ignoreFixtures ?? true),
      minEntropy: Number.isFinite(parsedEntropy) ? Math.max(0, parsedEntropy) : 3.2,
    };

    const findings = [];
    const scanSources = [
      ...(pasted ? [{ name: 'pasted-input.txt', text: asString(pasted, 'Code / text', 200_000) }] : []),
      ...files.map((file) => ({ file })),
    ];

    for (let index = 0; index < scanSources.length; index += 1) {
      if (context?.signal?.aborted) throw new DOMException('Aborted', 'AbortError');
      const source = scanSources[index];
      context?.onProgress?.({
        current: index + 1,
        total: scanSources.length,
        label: 'Scanning source for secrets',
      });
      if ('text' in source) {
        findings.push(...scanSecretsInText(source.name, source.text, options));
        continue;
      }
      const text = await source.file.text();
      findings.push(...scanSecretsInText(source.file.name, text, options));
    }

    const structuredFindings: Finding[] = findings.map((finding) => ({
      id: `secret-${finding.ruleId}`,
      title: `Potential ${finding.type} exposed`,
      severity: finding.confidence === 'high' ? 'high' : 'medium',
      confidence: finding.confidence,
      evidence: `${finding.location} — redacted preview: ${finding.maskedPreview}`,
      remediation: 'Rotate the exposed credential immediately, remove it from source history, and store secrets in a vault or environment variables.',
      source: 'github-secret',
      references: ['https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_password'],
    }));
    const raw = findings.length
      ? findings.map((finding) => `[${finding.location}] ${finding.type} (${finding.confidence}): ${finding.maskedPreview}`).join('\n')
      : 'No secrets detected';
    return {
      success: true,
      summary: `${findings.length} potential secret(s) found across ${scanSources.length} source(s)`,
      data: { findings, count: findings.length },
      rawOutput: raw,
      findings: structuredFindings,
      severity: findings.length > 0 ? 'high' : undefined,
      explanation: 'Scanning runs locally in the browser. Findings are redacted by default, deduplicated, filtered with entropy thresholds, and can ignore comments or test fixtures to reduce false positives.',
      items: findings.length
        ? findings.flatMap((finding) => ([
            { label: 'Type', value: finding.type, status: 'fail' as const },
            { label: 'Location', value: finding.location, status: 'info' as const },
            { label: 'Line', value: String(finding.line), status: 'info' as const },
            { label: 'Confidence', value: finding.confidence, status: finding.confidence === 'high' ? 'fail' as const : 'warn' as const },
            { label: 'Masked Preview', value: finding.maskedPreview, status: 'warn' as const },
          ]))
        : [{ label: 'Result', value: 'No secrets detected', status: 'pass' as const }],
    };
  },
};

export const cveLookupTool: ToolDefinition = {
  id: 'cve-lookup',
  slug: 'cve-lookup',
  name: 'CVE & KEV Lookup',
  category: 'osint',
  description: 'Search the NVD CVE API and enrich matching vulnerabilities with CISA KEV status, FIRST EPSS exploitation probability, and OSV.dev affected open-source packages.',
  shortDescription: 'Search CVEs and known exploited status',
  tags: ['cve', 'nvd', 'cisa', 'kev', 'vulnerability', 'exploit'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: true,
  inputs: [
    {
      id: 'query',
      label: 'CVE ID or Keyword',
      type: 'text',
      placeholder: 'e.g., CVE-2021-44228 or Microsoft Exchange',
      required: true,
    },
    {
      id: 'severity',
      label: 'Severity Filter',
      type: 'select',
      defaultValue: '',
      options: [
        { label: 'Any severity', value: '' },
        { label: 'Critical only', value: 'CRITICAL' },
        { label: 'High only', value: 'HIGH' },
        { label: 'Medium only', value: 'MEDIUM' },
        { label: 'Low only', value: 'LOW' },
      ],
    },
    { id: 'kevOnly', label: 'Known Exploited (CISA KEV) only', type: 'checkbox', defaultValue: false },
    { id: 'ransomwareOnly', label: 'Known ransomware campaign use only', type: 'checkbox', defaultValue: false },
    { id: 'resultsPerPage', label: 'Results Per Page', type: 'number', defaultValue: 10, helperText: '1-50 results per request' },
    { id: 'startIndex', label: 'Start Index', type: 'number', defaultValue: 0, helperText: 'Use the Next Start Index item to load the next page' },
  ],
  execute: async (inputs, context) => {
    const query = asString(inputs.query, 'CVE ID or keyword', 120).trim();
    const severity = (inputs.severity as string) || '';
    const kevOnly = Boolean(inputs.kevOnly);
    const ransomwareOnly = Boolean(inputs.ransomwareOnly);
    const resultsPerPage = Math.max(1, Math.min(Math.floor(Number(inputs.resultsPerPage) || 10), 50));
    const startIndex = Math.max(0, Math.floor(Number(inputs.startIndex) || 0));

    try {
      const response = await fetch('/api/cve', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, severity, kevOnly, ransomwareOnly, resultsPerPage, startIndex }),
        signal: context?.signal,
      });

      interface CveApiResponse extends Record<string, unknown> {
        success?: boolean;
        error?: string;
        message?: string;
        vulnerabilities?: unknown[];
        kevCatalogAvailable?: boolean;
        nextStartIndex?: number | null;
        startIndex?: number;
      }
      let resData: CveApiResponse | null = null;
      try {
        resData = (await response.json()) as CveApiResponse;
      } catch {
        resData = null;
      }
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `CVE lookup failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const vulnerabilities = (resData.vulnerabilities || []) as {
        id: string;
        description: string;
        published?: string;
        cvss?: { baseScore?: number; baseSeverity?: string; vectorString?: string } | null;
        epss?: { score: number; percentile: number; date?: string | null } | null;
        osvPackages?: Array<{ ecosystem: string; package: string; fixedVersions: string[] }>;
        weaknesses?: string[];
        references?: { url: string }[];
        cisaKev?: {
          vulnerabilityName: string;
          dateAdded: string;
          requiredAction: string;
          dueDate: string;
          knownRansomwareCampaignUse?: string;
        } | null;
      }[];

      const raw = vulnerabilities.length
        ? vulnerabilities
            .map((vuln) => {
              const cvss = vuln.cvss
                ? `${vuln.cvss.baseSeverity || 'UNKNOWN'} ${vuln.cvss.baseScore ?? 'N/A'} (${vuln.cvss.vectorString || 'no vector'})`
                : 'No CVSS data';
              const epssLine = vuln.epss
                ? `FIRST EPSS: ${(vuln.epss.score * 100).toFixed(2)}% probability (percentile ${(vuln.epss.percentile * 100).toFixed(1)}%)`
                : null;
              const osvLine =
                vuln.osvPackages && vuln.osvPackages.length > 0
                  ? `OSV.dev Affected Packages:\n${vuln.osvPackages
                      .map((pkg) => `- ${pkg.ecosystem}/${pkg.package}${pkg.fixedVersions.length ? ` (fixed: ${pkg.fixedVersions.slice(0, 3).join(', ')})` : ''}`)
                      .join('\n')}`
                  : null;
              return [
                vuln.id,
                `CVSS: ${cvss}`,
                `CISA KEV: ${vuln.cisaKev ? `YES - added ${vuln.cisaKev.dateAdded}` : 'No'}`,
                epssLine,
                `Published: ${vuln.published || 'N/A'}`,
                `Description: ${vuln.description}`,
                osvLine,
                `References:\n${(vuln.references || []).slice(0, 5).map((ref) => `- ${ref.url}`).join('\n') || '- N/A'}`,
              ]
                .filter(Boolean)
                .join('\n');
            })
            .join('\n\n----------------------------------------\n\n')
        : 'No CVEs found for this query.';

      const findings: Finding[] = [];
      const items: ToolResultItem[] = vulnerabilities.flatMap((vuln) => {
        const score = vuln.cvss?.baseScore || 0;
        const cvssStatus = score >= 9 ? 'fail' : score >= 7 ? 'warn' : 'info';
        if (vuln.cisaKev || score >= 7) {
          findings.push({
            id: vuln.id.toLowerCase(),
            title: `${vuln.id}${vuln.cisaKev ? ' (CISA KEV)' : ''}`,
            severity: vuln.cisaKev || score >= 9 ? 'critical' : 'high',
            confidence: 'high',
            evidence: `${vuln.cvss ? `CVSS ${vuln.cvss.baseSeverity ?? ''} ${score}` : 'CVSS N/A'}${vuln.epss ? ` | EPSS ${(vuln.epss.score * 100).toFixed(1)}%` : ''} — ${vuln.description.slice(0, 220)}`,
            remediation: vuln.cisaKev?.requiredAction || 'Apply vendor patches or compensating controls for affected versions.',
            source: 'cve-lookup',
            references: (vuln.references || []).slice(0, 3).map((ref) => ref.url),
          });
        }
        const rows: ToolResultItem[] = [
          {
            label: vuln.id,
            value: vuln.cvss
              ? `${vuln.cvss.baseSeverity || 'UNKNOWN'} ${vuln.cvss.baseScore ?? 'N/A'}`
              : 'No CVSS score',
            status: vuln.cisaKev ? 'fail' : cvssStatus,
          },
          {
            label: `${vuln.id} KEV`,
            value: vuln.cisaKev ? 'Known exploited in CISA KEV' : 'Not listed in CISA KEV',
            status: vuln.cisaKev ? 'fail' : 'info',
          },
        ];
        if (vuln.epss) {
          rows.push({
            label: `${vuln.id} EPSS`,
            value: `${(vuln.epss.score * 100).toFixed(2)}% (p${Math.round(vuln.epss.percentile * 100)})`,
            status: vuln.epss.score >= 0.5 ? 'fail' : vuln.epss.score >= 0.1 ? 'warn' : 'info',
          });
        }
        if (vuln.osvPackages && vuln.osvPackages.length > 0) {
          rows.push({
            label: `${vuln.id} OSV`,
            value: vuln.osvPackages.slice(0, 4).map((p) => `${p.ecosystem}/${p.package}`).join(', '),
            status: 'warn',
          });
        }
        return rows;
      });
      if (resData.kevCatalogAvailable === false && (kevOnly || ransomwareOnly)) {
        items.unshift({
          label: 'KEV Catalog',
          value: 'CISA KEV catalog was unavailable, so KEV filters could not be applied reliably',
          status: 'warn',
        });
      }
      if (typeof resData.nextStartIndex === 'number') {
        items.push({
          label: 'Next Start Index',
          value: String(resData.nextStartIndex),
          status: 'info',
        });
      }

      return {
        success: true,
        summary: `Showing ${vulnerabilities.length} CVE result(s) from index ${resData.startIndex ?? startIndex}; ${vulnerabilities.filter((v) => v.cisaKev).length} in CISA KEV`,
        data: resData,
        rawOutput: raw,
        severity: vulnerabilities.some((v) => v.cisaKev) ? 'critical' : undefined,
        explanation: 'Results come from the NVD CVE API enriched with CISA Known Exploited Vulnerabilities (KEV), FIRST EPSS 30-day exploitation probability scores, and OSV.dev affected packages for direct CVE lookups.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to query CVE intelligence APIs',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const osintTools: ToolDefinition[] = [emailFormatTool, githubSecretTool, cveLookupTool];
