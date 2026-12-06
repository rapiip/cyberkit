import type { Finding, ToolDefinition, ToolResultItem } from '../types';
import { asString, optionalString } from '../validation';

interface MxRecordResult {
  exchange: string;
  priority: number;
}

interface RecordEnvelope {
  provider: string;
  timestamp: string;
  confidence: string;
  ttl: number | null;
  unavailable: boolean;
  values: Array<string | MxRecordResult | Record<string, unknown>>;
  error?: string;
  /** RFC 7505 null MX: the domain explicitly accepts no mail. */
  nullMx?: boolean;
}

interface DnsHelpers {
  spf?: {
    value: string | null;
    records?: string[];
    present: boolean;
    verified?: boolean;
    lookupCount?: number;
    allQualifier?: string | null;
  };
  dmarc?: {
    value: string | null;
    present: boolean;
    verified?: boolean;
    policy?: string | null;
  };
  dkim?: {
    selectorsChecked: string[];
    selectorsFound: string[];
    present: boolean;
    verified?: boolean;
  };
  mtaSts?: {
    value: string | null;
    present: boolean;
  };
  bimi?: {
    value: string | null;
    present: boolean;
  };
}

interface FcrdnsResult {
  checkedIps: string[];
  ptrHosts: string[];
  confirmed: boolean;
  matches: Array<{ ptr: string; forwardIps: string[]; matched: boolean }>;
}

interface DnsLookupApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  hostname?: string;
  timestamp?: string;
  partial?: boolean;
  records?: Record<string, RecordEnvelope>;
  helpers?: DnsHelpers;
  fcrdns?: FcrdnsResult;
}

interface DohProviderResult {
  provider?: string;
  status: number;
  dnssecAuthenticated: boolean;
  answers: { data: string; TTL: number }[];
  comment?: string;
  unavailable: boolean;
  error?: string;
}

interface DohComparisonEntry {
  type: string;
  local: { unavailable: boolean; values: unknown[]; error?: string };
  doh: DohProviderResult;
  cloudflareDoh?: DohProviderResult;
  quad9Doh?: DohProviderResult;
}

interface DohApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  hostname?: string;
  provider?: string;
  timestamp?: string;
  partial?: boolean;
  comparisons?: DohComparisonEntry[];
}

async function parseJsonSafe<T>(response: Response): Promise<T | null> {
  try {
    return (await response.json()) as T;
  } catch {
    return null;
  }
}

function normalizeRecordAnswer(value: unknown): string {
  if (typeof value === 'string') return value.replace(/\.$/, '').trim().toLowerCase();
  if (value && typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    if (typeof obj.address === 'string') return obj.address.trim().toLowerCase();
    if (typeof obj.exchange === 'string') return `${obj.priority ?? ''} ${obj.exchange.replace(/\.$/, '').toLowerCase()}`.trim();
  }
  return JSON.stringify(value).toLowerCase();
}

export const dnsLookupTool: ToolDefinition = {
  id: 'dns-lookup',
  slug: 'dns-lookup',
  name: 'DNS Lookup',
  category: 'dns',
  description: 'Perform real-time DNS queries against a target domain. Retrieves active A, AAAA, MX, TXT, NS, CNAME, CAA, SOA, and Reverse DNS (PTR) records directly from authoritative servers.',
  shortDescription: 'Lookup active DNS records',
  tags: ['dns', 'lookup', 'records', 'domain', 'mx', 'txt'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: true,
  inputs: [
    {
      id: 'hostname',
      label: 'Domain or IP Address',
      type: 'text',
      placeholder: 'e.g., google.com or 8.8.8.8',
      required: true,
    },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'Domain or IP address', 2048).trim();
    try {
      const response = await fetch('/api/dns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, includeCname: true }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<DnsLookupApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `DNS Lookup failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const records = resData.records || {};
      const rawLines: string[] = [];
      rawLines.push(`DNS Lookup Results for: ${resData.hostname}`);
      rawLines.push(`Provider Timestamp: ${resData.timestamp || 'N/A'}`);
      rawLines.push('========================================\n');

      const items: ToolResultItem[] = [];
      const findings: Finding[] = [];

      const recordTypes = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'CAA', 'SOA', 'PTR'] as const;
      recordTypes.forEach((type) => {
        const record = records[type];
        if (record) {
          rawLines.push(`[${type} Records] Provider=${record.provider} Confidence=${record.confidence} TTL=${record.ttl ?? 'N/A'}`);
          if (record.unavailable) {
            rawLines.push(`- Unavailable: ${record.error || 'No response'}`);
            items.push({ label: `${type} Status`, value: 'Unavailable', status: 'warn' });
            rawLines.push('');
            return;
          }

          const val = record.values;
          if (type === 'MX') {
            if (record.nullMx) {
              rawLines.push('- Null MX (RFC 7505): domain explicitly accepts no email');
              items.push({ label: 'MX Record', value: 'Null MX (no mail service)', status: 'info' });
              rawLines.push('');
              return;
            }
            (val as MxRecordResult[]).forEach((r) => {
              rawLines.push(`- Exchange: ${r.exchange} | Priority: ${r.priority}`);
              items.push({ label: 'MX Record', value: `${r.exchange} (Priority: ${r.priority})`, status: 'info' });
            });
          } else {
            (val as Array<string | Record<string, unknown>>).forEach((r) => {
              const rendered = typeof r === 'string' ? r : JSON.stringify(r);
              rawLines.push(`- ${rendered}`);
              items.push({ label: `${type} Record`, value: rendered, status: 'info' });
            });
          }
          rawLines.push('');
        }
      });

      if (resData.helpers?.spf) {
        const spf = resData.helpers.spf;
        items.push({
          label: 'SPF',
          value: spf.present ? spf.value || 'present' : spf.verified === false ? 'unverified (lookup failed)' : 'not found',
          status: spf.present ? 'pass' : 'warn',
        });
        if (!spf.present && spf.verified !== false) {
          findings.push({
            id: 'dns-missing-spf',
            title: 'Missing SPF record',
            severity: 'medium',
            confidence: 'high',
            evidence: `No v=spf1 TXT record found for ${resData.hostname}.`,
            remediation: 'Publish an SPF TXT record defining authorized mail senders (or "v=spf1 -all" if the domain does not send email).',
            source: 'dns-lookup',
            references: ['https://datatracker.ietf.org/doc/html/rfc7208'],
          });
        }
      }
      if (resData.helpers?.dmarc) {
        const dmarc = resData.helpers.dmarc;
        items.push({
          label: 'DMARC',
          value: dmarc.present ? dmarc.value || 'present' : dmarc.verified === false ? 'unverified (lookup failed)' : 'not found',
          status: dmarc.present ? 'pass' : 'warn',
        });
        if (!dmarc.present && dmarc.verified !== false) {
          findings.push({
            id: 'dns-missing-dmarc',
            title: 'Missing DMARC record',
            severity: 'medium',
            confidence: 'high',
            evidence: `No v=DMARC1 TXT record found at _dmarc.${resData.hostname}.`,
            remediation: 'Publish a DMARC record at _dmarc.<domain> starting with p=none for monitoring and progressing to p=quarantine or p=reject.',
            source: 'dns-lookup',
            references: ['https://datatracker.ietf.org/doc/html/rfc7489'],
          });
        }
      }
      if (resData.helpers?.dkim) {
        const dkim = resData.helpers.dkim;
        const value = dkim.present
          ? `selectors: ${dkim.selectorsFound.join(', ')}`
          : dkim.verified === false
            ? 'unverified (lookup failed)'
            : 'not found in common selectors';
        items.push({ label: 'DKIM', value, status: dkim.present ? 'pass' : 'warn' });
      }
      if (records.CAA && !records.CAA.unavailable && records.CAA.values.length === 0) {
        findings.push({
          id: 'dns-missing-caa',
          title: 'No CAA record configured',
          severity: 'low',
          confidence: 'medium',
          evidence: `No Certification Authority Authorization (CAA) record was returned for ${resData.hostname}.`,
          remediation: 'Publish CAA records restricting which Certificate Authorities are permitted to issue TLS certificates for this domain.',
          source: 'dns-lookup',
          references: ['https://datatracker.ietf.org/doc/html/rfc8659'],
        });
      }

      if (items.length === 0) {
        rawLines.push('No DNS records found for this domain.');
      }

      return {
        success: true,
        summary: `${resData.hostname} — ${items.length} result item(s)${resData.partial ? ' (partial)' : ''}`,
        data: resData,
        rawOutput: rawLines.join('\n'),
        explanation: `DNS maps domain names like "${resData.hostname}" to network records. Results include provider metadata, timestamps, TTL when available, partial-result handling, and email-authentication helpers for SPF, DMARC, and common DKIM selectors.`,
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to communicate with DNS Lookup API',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const emailAuthAuditTool: ToolDefinition = {
  id: 'email-auth-audit',
  slug: 'email-auth-audit',
  name: 'Email Authentication Audit',
  category: 'dns',
  description: 'Audit SPF (including RFC 7208 10-lookup limit), DMARC policy enforcement, common DKIM selectors, MTA-STS, and BIMI DNS controls for a domain.',
  shortDescription: 'Audit SPF, DMARC, DKIM, MTA-STS, and BIMI',
  tags: ['email', 'spf', 'dmarc', 'dkim', 'mta-sts', 'bimi', 'dns', 'spoofing'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: true,
  inputs: [
    {
      id: 'hostname',
      label: 'Domain Name',
      type: 'text',
      placeholder: 'e.g., example.com',
      required: true,
    },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'Domain name', 2048).trim();
    try {
      const response = await fetch('/api/dns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<DnsLookupApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `Email authentication audit failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const target = resData.hostname || hostname;
      const helpers = resData.helpers || {};
      const spf = helpers.spf;
      const dmarc = helpers.dmarc;
      const dkim = helpers.dkim;
      const mtaSts = helpers.mtaSts;
      const bimi = helpers.bimi;
      const nullMx = Boolean(resData.records?.MX?.nullMx);

      const items: ToolResultItem[] = [];
      const findings: Finding[] = [];
      const rawLines: string[] = [
        `Email Authentication Audit for: ${target}`,
        `Timestamp: ${resData.timestamp || 'N/A'}`,
        `Null MX (RFC 7505): ${nullMx ? 'Yes (domain does not accept mail)' : 'No'}`,
        '========================================',
      ];

      // SPF analysis
      const spfLookups = spf?.lookupCount ?? 0;
      const spfQualifier = spf?.allQualifier ?? null;
      const spfRecordsCount = spf?.records?.length ?? (spf?.present ? 1 : 0);
      if (!spf?.present) {
        items.push({
          label: 'SPF',
          value: spf?.verified === false ? 'Unverified (DNS error)' : 'Missing',
          status: spf?.verified === false ? 'warn' : 'fail',
        });
        rawLines.push(`SPF: ${spf?.verified === false ? 'Unverified' : 'MISSING'}`);
        if (spf?.verified !== false) {
          findings.push({
            id: 'email-auth-missing-spf',
            title: 'Missing SPF record',
            severity: nullMx ? 'low' : 'high',
            confidence: 'high',
            evidence: `No v=spf1 TXT record found on ${target}.`,
            remediation: nullMx
              ? 'Even with Null MX, publish "v=spf1 -all" to prevent outbound sender spoofing.'
              : 'Publish an SPF record enumerating authorized mail servers and ending with "-all" or "~all".',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7208'],
          });
        }
      } else {
        const spfPermError = spfRecordsCount > 1 || spfLookups > 10;
        const spfPassAll = spfQualifier === '+all';
        const spfNeutral = spfQualifier === '?all';
        items.push({
          label: 'SPF',
          value: spf.value || 'present',
          status: spfPassAll || spfPermError ? 'fail' : spfNeutral ? 'warn' : 'pass',
          details: `DNS lookups: ${spfLookups}/10 | Qualifier: ${spfQualifier ?? 'none'}${spfRecordsCount > 1 ? ` | ${spfRecordsCount} SPF records (RFC violation)` : ''}`,
        });
        rawLines.push(`SPF: ${spf.value}`);
        rawLines.push(`  Lookups: ${spfLookups}/10 | All qualifier: ${spfQualifier ?? 'none'} | Record count: ${spfRecordsCount}`);

        if (spfRecordsCount > 1) {
          findings.push({
            id: 'email-auth-multiple-spf',
            title: 'Multiple SPF TXT records cause PermError',
            severity: 'high',
            confidence: 'high',
            evidence: `${spfRecordsCount} v=spf1 TXT records found on ${target}.`,
            remediation: 'Merge all SPF mechanisms into a single v=spf1 TXT record per RFC 7208 section 3.2.',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7208#section-3.2'],
          });
        }
        if (spfPassAll) {
          findings.push({
            id: 'email-auth-spf-pass-all',
            title: 'SPF uses permissive +all mechanism',
            severity: 'critical',
            confidence: 'high',
            evidence: `SPF record "${spf.value}" authorizes every IP address on the internet (+all).`,
            remediation: 'Replace "+all" with "-all" (hard fail) or "~all" (soft fail) immediately.',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.2'],
          });
        } else if (spfNeutral) {
          findings.push({
            id: 'email-auth-spf-neutral-all',
            title: 'SPF ends with neutral ?all policy',
            severity: 'medium',
            confidence: 'high',
            evidence: `SPF record "${spf.value}" uses ?all, which provides no spoofing protection.`,
            remediation: 'Tighten the SPF qualifier to "~all" or "-all" once all legitimate senders are listed.',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7208'],
          });
        }
        if (spfLookups > 10) {
          findings.push({
            id: 'email-auth-spf-lookup-limit',
            title: 'SPF exceeds RFC 7208 10-DNS-lookup limit',
            severity: 'high',
            confidence: 'medium',
            evidence: `Top-level SPF record contains ${spfLookups} lookup mechanisms (limit is 10 before nested includes).`,
            remediation: 'Flatten or consolidate SPF include/a/mx mechanisms so total DNS lookups remain at or below 10.',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4'],
          });
        }
      }

      // DMARC analysis
      if (!dmarc?.present) {
        items.push({
          label: 'DMARC',
          value: dmarc?.verified === false ? 'Unverified (DNS error)' : 'Missing',
          status: dmarc?.verified === false ? 'warn' : 'fail',
        });
        rawLines.push(`DMARC: ${dmarc?.verified === false ? 'Unverified' : 'MISSING'}`);
        if (dmarc?.verified !== false) {
          findings.push({
            id: 'email-auth-missing-dmarc',
            title: 'Missing DMARC record',
            severity: 'high',
            confidence: 'high',
            evidence: `No v=DMARC1 TXT record found at _dmarc.${target}.`,
            remediation: 'Publish a DMARC record with rua reporting and migrate from p=none to p=quarantine or p=reject.',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7489'],
          });
        }
      } else {
        const policy = dmarc.policy ?? 'unknown';
        const enforced = policy === 'reject' || policy === 'quarantine';
        items.push({
          label: 'DMARC',
          value: dmarc.value || 'present',
          status: enforced ? 'pass' : 'warn',
          details: `Policy: p=${policy}`,
        });
        rawLines.push(`DMARC (p=${policy}): ${dmarc.value}`);
        if (policy === 'none') {
          findings.push({
            id: 'email-auth-dmarc-none',
            title: 'DMARC policy is monitoring-only (p=none)',
            severity: 'medium',
            confidence: 'high',
            evidence: `_dmarc.${target} specifies p=none, which instructs receivers not to quarantine or reject spoofed mail.`,
            remediation: 'Review DMARC aggregate reports (rua) and advance policy to p=quarantine or p=reject.',
            source: 'email-auth-audit',
            references: ['https://datatracker.ietf.org/doc/html/rfc7489#section-6.3'],
          });
        }
      }

      // DKIM analysis
      if (dkim?.present) {
        items.push({
          label: 'DKIM',
          value: `Found selector(s): ${dkim.selectorsFound.join(', ')}`,
          status: 'pass',
          details: `Checked common selectors: ${dkim.selectorsChecked.join(', ')}`,
        });
        rawLines.push(`DKIM: Present (${dkim.selectorsFound.join(', ')})`);
      } else {
        items.push({
          label: 'DKIM',
          value: dkim?.verified === false ? 'Unverified (partial DNS error)' : 'Not found in common selectors',
          status: 'info',
          details: `Checked: ${(dkim?.selectorsChecked ?? []).join(', ')} (custom selectors cannot be enumerated via DNS)`,
        });
        rawLines.push(`DKIM: Not found among common selectors (${(dkim?.selectorsChecked ?? []).join(', ')})`);
      }

      // MTA-STS & BIMI
      items.push({
        label: 'MTA-STS',
        value: mtaSts?.present ? mtaSts.value || 'Present' : 'Not configured',
        status: mtaSts?.present ? 'pass' : 'info',
      });
      rawLines.push(`MTA-STS: ${mtaSts?.present ? mtaSts.value : 'Not configured'}`);
      if (!mtaSts?.present && !nullMx) {
        findings.push({
          id: 'email-auth-missing-mta-sts',
          title: 'MTA-STS not configured',
          severity: 'low',
          confidence: 'medium',
          evidence: `No v=STSv1 record found at _mta-sts.${target}.`,
          remediation: 'Consider deploying MTA-STS (RFC 8461) to enforce TLS encryption for inbound SMTP delivery.',
          source: 'email-auth-audit',
          references: ['https://datatracker.ietf.org/doc/html/rfc8461'],
        });
      }

      items.push({
        label: 'BIMI',
        value: bimi?.present ? bimi.value || 'Present' : 'Not configured',
        status: bimi?.present ? 'pass' : 'info',
      });
      rawLines.push(`BIMI: ${bimi?.present ? bimi.value : 'Not configured'}`);

      const highOrCrit = findings.filter((f) => f.severity === 'critical' || f.severity === 'high').length;
      return {
        success: true,
        summary: `${target} — SPF: ${spf?.present ? 'present' : 'missing'}, DMARC: ${dmarc?.policy ? `p=${dmarc.policy}` : 'missing'}, ${findings.length} finding(s)`,
        data: resData,
        rawOutput: rawLines.join('\n'),
        severity: highOrCrit > 0 ? 'high' : findings.length > 0 ? 'medium' : 'info',
        explanation: 'Email authentication combines SPF (authorized sending IPs), DKIM (cryptographic message signing), DMARC (alignment and enforcement policy), and MTA-STS (SMTP TLS enforcement) to stop domain spoofing and downgrade attacks.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to run Email Authentication Audit',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const dnsOverHttpsTool: ToolDefinition = {
  id: 'dns-over-https',
  slug: 'dns-over-https',
  name: 'DNS over HTTPS Lookup',
  category: 'dns',
  description: 'Query Google Public DNS over HTTPS with DNSSEC validation details. Useful when you want resolver output from a public DoH API instead of the local server resolver.',
  shortDescription: 'Query Google Public DNS DoH records',
  tags: ['dns', 'doh', 'google', 'dnssec', 'records'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    {
      id: 'hostname',
      label: 'Domain Name',
      type: 'text',
      placeholder: 'e.g., example.com',
      required: true,
    },
    {
      id: 'type',
      label: 'Record Type',
      type: 'select',
      defaultValue: '',
      options: [
        { label: 'All common records', value: '' },
        { label: 'A', value: 'A' },
        { label: 'AAAA', value: 'AAAA' },
        { label: 'MX', value: 'MX' },
        { label: 'TXT', value: 'TXT' },
        { label: 'NS', value: 'NS' },
        { label: 'CNAME', value: 'CNAME' },
        { label: 'CAA', value: 'CAA' },
      ],
    },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'Domain name', 2048).trim();
    const type = optionalString(inputs.type) || undefined;

    try {
      const response = await fetch('/api/doh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, type }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<DohApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `DNS over HTTPS lookup failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const items: ToolResultItem[] = [];
      const rawLines = [
        `Provider: ${resData.provider}`,
        `Hostname: ${resData.hostname}`,
        `Timestamp: ${resData.timestamp || 'N/A'}`,
        '========================================',
      ];

      for (const result of resData.comparisons || []) {
        rawLines.push(`\n[${result.type}]`);
        rawLines.push(`Local Resolver: ${result.local.unavailable ? result.local.error || 'Unavailable' : JSON.stringify(result.local.values)}`);
        rawLines.push(`Google DoH: status=${result.doh.status} DNSSEC_AD=${result.doh.dnssecAuthenticated}${result.doh.comment ? ` comment=${result.doh.comment}` : ''}`);
        if (!result.doh.answers.length) {
          items.push({ label: `${result.type} Comparison`, value: 'No DoH answers', status: result.doh.unavailable ? 'fail' : 'warn' });
          continue;
        }
        result.doh.answers.forEach((answer) => {
          rawLines.push(`- ${answer.data} (TTL ${answer.TTL})`);
          items.push({
            label: `${result.type} Record`,
            value: `${answer.data} (TTL ${answer.TTL})`,
            status: result.doh.dnssecAuthenticated ? 'pass' : 'info',
          });
        });
      }

      return {
        success: true,
        summary: `Resolver comparison returned ${items.length} answer item(s) for ${resData.hostname}${resData.partial ? ' (partial)' : ''}`,
        data: resData,
        rawOutput: rawLines.join('\n'),
        explanation: 'This tool compares the local resolver with Google Public DNS over HTTPS. The DNSSEC AD flag indicates whether Google validated authenticated DNSSEC data for a response.',
        items,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to query DNS over HTTPS API',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const dnsPropagationCheckTool: ToolDefinition = {
  id: 'dns-propagation-check',
  slug: 'dns-propagation-check',
  name: 'DNS Propagation Checker',
  category: 'dns',
  description: 'Compare DNS answers and DNSSEC status across Local, Google Public DNS, Cloudflare (1.1.1.1), and Quad9 (9.9.9.9) over HTTPS to detect propagation lag or split-horizon discrepancies.',
  shortDescription: 'Compare DNS propagation across multiple DoH resolvers',
  tags: ['dns', 'propagation', 'doh', 'cloudflare', 'google', 'quad9', 'dnssec'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    {
      id: 'hostname',
      label: 'Domain Name',
      type: 'text',
      placeholder: 'e.g., example.com',
      required: true,
    },
    {
      id: 'type',
      label: 'Record Type',
      type: 'select',
      defaultValue: 'A',
      options: [
        { label: 'A', value: 'A' },
        { label: 'AAAA', value: 'AAAA' },
        { label: 'MX', value: 'MX' },
        { label: 'TXT', value: 'TXT' },
        { label: 'NS', value: 'NS' },
        { label: 'CNAME', value: 'CNAME' },
        { label: 'CAA', value: 'CAA' },
      ],
    },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'Domain name', 2048).trim();
    const type = optionalString(inputs.type, 'A') || 'A';

    try {
      const response = await fetch('/api/doh', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, type, includePropagation: true }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<DohApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `DNS propagation check failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const comparison = resData.comparisons?.[0];
      const items: ToolResultItem[] = [];
      const findings: Finding[] = [];
      const rawLines = [
        `DNS Propagation Check for: ${resData.hostname} (${type})`,
        `Timestamp: ${resData.timestamp || 'N/A'}`,
        '========================================',
      ];

      if (!comparison) {
        return {
          success: true,
          summary: `No propagation data returned for ${resData.hostname} (${type})`,
          data: resData,
          rawOutput: rawLines.join('\n'),
          items: [{ label: 'Result', value: 'No comparison entries returned', status: 'warn' }],
        };
      }

      const resolverEntries: Array<{
        name: string;
        unavailable: boolean;
        answers: string[];
        dnssec?: boolean;
        error?: string;
      }> = [
        {
          name: 'Local Resolver',
          unavailable: comparison.local.unavailable,
          answers: comparison.local.values.map(normalizeRecordAnswer).sort(),
          error: comparison.local.error,
        },
        {
          name: 'Google DoH',
          unavailable: comparison.doh.unavailable,
          answers: comparison.doh.answers.map((a) => normalizeRecordAnswer(a.data)).sort(),
          dnssec: comparison.doh.dnssecAuthenticated,
          error: comparison.doh.error,
        },
      ];
      if (comparison.cloudflareDoh) {
        resolverEntries.push({
          name: 'Cloudflare DoH',
          unavailable: comparison.cloudflareDoh.unavailable,
          answers: comparison.cloudflareDoh.answers.map((a) => normalizeRecordAnswer(a.data)).sort(),
          dnssec: comparison.cloudflareDoh.dnssecAuthenticated,
          error: comparison.cloudflareDoh.error,
        });
      }
      if (comparison.quad9Doh) {
        resolverEntries.push({
          name: 'Quad9 DoH',
          unavailable: comparison.quad9Doh.unavailable,
          answers: comparison.quad9Doh.answers.map((a) => normalizeRecordAnswer(a.data)).sort(),
          dnssec: comparison.quad9Doh.dnssecAuthenticated,
          error: comparison.quad9Doh.error,
        });
      }

      const availableSignatures = new Set<string>();
      for (const entry of resolverEntries) {
        if (entry.unavailable) {
          items.push({
            label: entry.name,
            value: entry.error || 'Unavailable',
            status: 'warn',
          });
          rawLines.push(`${entry.name}: UNAVAILABLE (${entry.error || 'no response'})`);
        } else {
          const joined = entry.answers.length ? entry.answers.join(', ') : '(no records)';
          availableSignatures.add(joined);
          items.push({
            label: entry.name,
            value: joined,
            status: entry.answers.length ? 'pass' : 'info',
            ...(entry.dnssec !== undefined ? { details: `DNSSEC AD: ${entry.dnssec ? 'authenticated' : 'not set'}` } : {}),
          });
          rawLines.push(`${entry.name}: ${joined}${entry.dnssec !== undefined ? ` [DNSSEC_AD=${entry.dnssec}]` : ''}`);
        }
      }

      const consistent = availableSignatures.size <= 1;
      items.unshift({
        label: 'Propagation Consensus',
        value: consistent ? 'Consistent across responding resolvers' : `${availableSignatures.size} distinct answer sets observed`,
        status: consistent ? 'pass' : 'warn',
      });
      rawLines.push(`\nConsensus: ${consistent ? 'CONSISTENT' : 'DIVERGENT'}`);

      if (!consistent) {
        findings.push({
          id: 'dns-propagation-divergence',
          title: `Divergent ${type} DNS answers across resolvers`,
          severity: 'low',
          confidence: 'medium',
          evidence: `${availableSignatures.size} distinct answer sets were returned for ${resData.hostname} (${type}) across responding resolvers.`,
          remediation: 'Verify whether DNS records are mid-propagation (check TTL), using geo-DNS/anycast load balancing, or misconfigured across authoritative nameservers.',
          source: 'dns-propagation-check',
          references: ['https://datatracker.ietf.org/doc/html/rfc8484'],
        });
      }

      return {
        success: true,
        summary: `${resData.hostname} (${type}) — ${consistent ? 'consistent' : 'divergent'} across ${resolverEntries.filter((e) => !e.unavailable).length}/${resolverEntries.length} resolvers`,
        data: { ...resData, consistent },
        rawOutput: rawLines.join('\n'),
        explanation: 'Multi-resolver DNS-over-HTTPS comparison queries Google, Cloudflare, and Quad9 alongside the local resolver to surface propagation lag, stale caches, or split-horizon DNS differences.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to check DNS propagation',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const fcrdnsCheckTool: ToolDefinition = {
  id: 'fcrdns-check',
  slug: 'fcrdns-check',
  name: 'Forward-Confirmed Reverse DNS (FCrDNS)',
  category: 'dns',
  description: 'Verify Forward-Confirmed Reverse DNS (FCrDNS) by resolving PTR records for an IP or host and checking that those PTR hostnames resolve back to the original IP address.',
  shortDescription: 'Verify PTR and forward A/AAAA confirmation',
  tags: ['fcrdns', 'ptr', 'rdns', 'reverse-dns', 'dns', 'mail'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    {
      id: 'hostname',
      label: 'IP Address or Domain',
      type: 'text',
      placeholder: 'e.g., 8.8.8.8 or dns.google',
      required: true,
    },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'IP address or domain', 2048).trim();
    try {
      const response = await fetch('/api/dns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname, includeFcrdns: true }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<DnsLookupApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `FCrDNS lookup failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const fcrdns = resData.fcrdns;
      const checkedIps = fcrdns?.checkedIps ?? [];
      const ptrHosts = fcrdns?.ptrHosts ?? [];
      const matches = fcrdns?.matches ?? [];
      const confirmed = Boolean(fcrdns?.confirmed);

      const items: ToolResultItem[] = [
        { label: 'Target', value: resData.hostname || hostname, status: 'info' },
        { label: 'Checked IP(s)', value: checkedIps.join(', ') || 'None', status: checkedIps.length ? 'info' : 'warn' },
        { label: 'PTR Host(s)', value: ptrHosts.join(', ') || 'None found', status: ptrHosts.length ? 'info' : 'warn' },
        { label: 'FCrDNS Status', value: confirmed ? 'CONFIRMED' : 'NOT CONFIRMED', status: confirmed ? 'pass' : 'fail' },
      ];

      for (const entry of matches) {
        items.push({
          label: `PTR ${entry.ptr}`,
          value: entry.matched ? 'Forward match confirmed' : 'No matching forward A/AAAA record',
          status: entry.matched ? 'pass' : 'fail',
          details: `Forward IPs: ${entry.forwardIps.join(', ') || 'none'}`,
        });
      }

      const findings: Finding[] = [];
      if (ptrHosts.length === 0) {
        findings.push({
          id: 'fcrdns-missing-ptr',
          title: 'Missing reverse DNS (PTR) record',
          severity: 'low',
          confidence: 'high',
          evidence: `No PTR record was returned for ${checkedIps.join(', ') || hostname}.`,
          remediation: 'Configure a PTR record with your IP block provider if this host sends outbound email or requires reverse DNS identification.',
          source: 'fcrdns-check',
          references: ['https://datatracker.ietf.org/doc/html/rfc1912#section-2.1'],
        });
      } else if (!confirmed) {
        findings.push({
          id: 'fcrdns-mismatch',
          title: 'Reverse DNS PTR is not forward-confirmed',
          severity: 'medium',
          confidence: 'high',
          evidence: `PTR host(s) ${ptrHosts.join(', ')} did not resolve forward to ${checkedIps.join(', ')}.`,
          remediation: 'Ensure the PTR hostname publishes an A/AAAA record resolving back to the originating IP address to pass FCrDNS checks.',
          source: 'fcrdns-check',
          references: ['https://datatracker.ietf.org/doc/html/rfc1912#section-2.1'],
        });
      }

      const rawLines = [
        `FCrDNS Check for: ${resData.hostname || hostname}`,
        `Checked IPs: ${checkedIps.join(', ') || 'None'}`,
        `PTR Hosts: ${ptrHosts.join(', ') || 'None'}`,
        `Confirmed: ${confirmed ? 'YES' : 'NO'}`,
        '----------------------------------------',
        ...(matches.length
          ? matches.map((m) => `- ${m.ptr} -> [${m.forwardIps.join(', ') || 'no A/AAAA'}] (${m.matched ? 'MATCH' : 'MISMATCH'})`)
          : ['- No PTR records available to forward-confirm.']),
      ];

      return {
        success: true,
        summary: `${resData.hostname || hostname} — FCrDNS ${confirmed ? 'confirmed' : 'not confirmed'} (${ptrHosts.length} PTR host(s))`,
        data: resData,
        rawOutput: rawLines.join('\n'),
        explanation: 'Forward-Confirmed Reverse DNS verifies that an IP address maps to a PTR hostname and that the PTR hostname resolves back to the same IP. Mail servers and anti-abuse systems rely on FCrDNS to detect spoofed PTR records.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to check FCrDNS',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const whoisLookupTool: ToolDefinition = {
  id: 'whois-lookup',
  slug: 'whois-lookup',
  name: 'RDAP / WHOIS Domain Lookup',
  category: 'dns',
  description: 'Query RDAP registration data for a domain, IPv4/IPv6 address, or ASN to retrieve registrar, status, event dates, name servers, and raw registration metadata.',
  shortDescription: 'Query RDAP registration details',
  tags: ['rdap', 'whois', 'registrar', 'domain', 'ip', 'asn', 'expiry', 'owner'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    {
      id: 'hostname',
      label: 'Domain Name, IP, or ASN',
      type: 'text',
      placeholder: 'e.g., example.com, 8.8.8.8, or AS15169',
      required: true,
    },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'Domain name, IP, or ASN', 2048).trim();

    try {
      const response = await fetch('/api/rdap', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<Record<string, unknown> & { success: boolean; error?: string; message?: string }>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `RDAP lookup failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const events = (resData.events || []) as { eventAction?: string; eventDate?: string }[];
      const nameservers = (resData.nameservers || []) as string[];
      const statuses = (resData.status || []) as string[];
      const targetName = String(resData.domainName || resData.domain || resData.hostname || hostname);
      const items: ToolResultItem[] = [
        { label: 'Resource', value: targetName, status: 'info' },
        ...(resData.resourceType ? [{ label: 'Resource Type', value: String(resData.resourceType).toUpperCase(), status: 'info' as const }] : []),
        { label: 'Registrar / Org', value: String(resData.registrar || 'Not disclosed'), status: 'info' },
        { label: 'Status', value: statuses.join(', ') || 'N/A', status: 'info' },
        { label: 'Port 43 WHOIS', value: String(resData.port43 || 'N/A'), status: 'info' },
        { label: 'Provider', value: String(resData.provider || 'Unknown'), status: 'info' },
        { label: 'Timestamp', value: String(resData.timestamp || 'N/A'), status: 'info' },
      ];

      events.forEach((event) => {
        if (event.eventAction && event.eventDate) {
          items.push({ label: event.eventAction, value: event.eventDate, status: 'info' });
        }
      });

      nameservers.forEach((ns) => {
        items.push({ label: 'Name Server', value: ns, status: 'info' });
      });

      const rawText = `Provider: ${resData.provider}
Resource: ${targetName}
Registrar: ${resData.registrar || 'Not disclosed'}
Status: ${statuses.join(', ') || 'N/A'}
Port 43 WHOIS: ${resData.port43 || 'N/A'}

Events:
${events.map((event) => `- ${event.eventAction || 'event'}: ${event.eventDate || 'unknown'}`).join('\n') || '- N/A'}

Name Servers:
${nameservers.map((ns) => `- ${ns}`).join('\n') || '- N/A'}
`;

      return {
        success: true,
        summary: `RDAP registration data retrieved for ${targetName}`,
        data: resData,
        rawOutput: rawText,
        explanation: 'RDAP is the structured HTTP/JSON successor to classic WHOIS. It returns standardized registration events, statuses, registrar information, and name server data for domains, IPs, and ASNs.',
        items,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to retrieve RDAP details',
        data: {},
        rawOutput: `Error contacting RDAP service: ${message}`,
      };
    }
  },
};

export const dnsTools: ToolDefinition[] = [
  dnsLookupTool,
  emailAuthAuditTool,
  dnsOverHttpsTool,
  dnsPropagationCheckTool,
  fcrdnsCheckTool,
  whoisLookupTool,
];
