import type { Finding, ToolDefinition, ToolResultItem } from '../types';
import { asString, optionalString } from '../validation';
import { analyzeCidr, analyzeSubnet } from './utils';
import {
  verdictStatus,
  type EnrichableIndicatorType,
  type EnrichmentResponse,
} from '../enrichment-client';

interface InternetDbData {
  ip?: string;
  ports?: number[];
  cpes?: string[];
  hostnames?: string[];
  tags?: string[];
  vulns?: string[];
}

interface BgpData {
  provider?: string;
  prefix?: string | null;
  asn?: string | null;
  holder?: string | null;
  rpkiStatus?: string | null;
}

interface IpApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  provider?: string;
  timestamp?: string;
  input?: string;
  ip?: string;
  country?: string;
  countryCode?: string;
  region?: string;
  city?: string;
  zip?: string;
  latitude?: number;
  longitude?: number;
  timezone?: string;
  isp?: string;
  organization?: string;
  asn?: string;
  precisionDisclaimer?: string;
  internetDb?: InternetDbData | null;
  bgp?: BgpData | null;
  threatIntel?: {
    configuredProviders?: string[];
    providers?: Record<string, unknown>;
    results?: Record<string, unknown>;
  };
}

function detectIndicatorType(value: string): EnrichableIndicatorType {
  const trimmed = value.trim();
  if (/^https?:\/\//i.test(trimmed)) return 'url';
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(trimmed)) return 'hash';
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(trimmed) || trimmed.includes(':')) return 'ip';
  return 'domain';
}

export const cidrCalculatorTool: ToolDefinition = {
  id: 'cidr-calculator',
  slug: 'cidr-calculator',
  name: 'CIDR Calculator',
  category: 'network',
  description: 'Calculate IP address ranges, subnet masks, and host counts from CIDR notation. Supports both IPv4 and IPv6 CIDR blocks.',
  shortDescription: 'Calculate IP ranges from CIDR notation',
  tags: ['cidr', 'ip', 'subnet', 'network', 'range'],
  difficulty: 'intermediate',
  executionType: 'client',
  isFeatured: false,
  inputs: [
    { id: 'cidr', label: 'CIDR Block', type: 'text', placeholder: '192.168.1.0/24', required: true },
  ],
  execute: async (inputs) => {
    try {
      const cidr = asString(inputs.cidr, 'CIDR block', 128).trim();
      const result = analyzeCidr(cidr);
      const raw = [
        `CIDR: ${cidr}`,
        `IP Version: IPv${result.version}`,
        `Network: ${result.network}/${result.prefix}`,
        result.broadcast ? `Broadcast: ${result.broadcast}` : null,
        `Range Start: ${result.rangeStart}`,
        `Range End: ${result.rangeEnd}`,
        `First Host: ${result.firstHost}`,
        `Last Host: ${result.lastHost}`,
        `Subnet Mask: ${result.subnetMask}`,
        `Wildcard: ${result.wildcard}`,
        `Host Count: ${result.hostCount}`,
        `Reverse DNS Zone: ${result.reverseZone}`,
        `Binary Address: ${result.binaryAddress}`,
        `Binary Mask: ${result.binaryMask}`,
        result.splitSuggestions.length ? `Split Suggestions: ${result.splitSuggestions.join(', ')}` : null,
      ].filter(Boolean).join('\n');

      return {
        success: true,
        summary: `${result.network}/${result.prefix} — ${result.hostCount} host(s)`,
        data: result,
        rawOutput: raw,
        items: [
          { label: 'Network', value: `${result.network}/${result.prefix}`, status: 'info' },
          ...(result.broadcast ? [{ label: 'Broadcast', value: result.broadcast, status: 'info' as const }] : []),
          { label: 'Range', value: `${result.rangeStart} → ${result.rangeEnd}`, status: 'info' },
          { label: 'Hosts', value: result.hostCount, status: 'info' },
          { label: 'Reverse Zone', value: result.reverseZone, status: 'info' },
          { label: 'Split', value: result.splitSuggestions.join(' | ') || 'No smaller split available', status: 'info' },
        ],
      };
    } catch (error) {
      return {
        success: false,
        summary: error instanceof Error ? error.message : 'Invalid CIDR format',
        data: {},
        rawOutput: `Error: ${error instanceof Error ? error.message : 'Use format like 192.168.1.0/24 or 2001:db8::/64'}`,
      };
    }
  },
};

export const subnetCalculatorTool: ToolDefinition = {
  id: 'subnet-calculator',
  slug: 'subnet-calculator',
  name: 'Subnet Calculator',
  category: 'network',
  description: 'Calculate subnet information from an IP address and subnet mask or prefix length. Determine network address, broadcast, usable range, and wildcard mask.',
  shortDescription: 'Calculate subnet details from IP and mask',
  tags: ['subnet', 'ip', 'mask', 'network', 'wildcard'],
  difficulty: 'intermediate',
  executionType: 'client',
  isFeatured: false,
  inputs: [
    { id: 'ip', label: 'IP Address', type: 'text', placeholder: '192.168.1.100', required: true },
    { id: 'mask', label: 'Subnet Mask or Prefix', type: 'text', placeholder: '255.255.255.0 or /24', required: true },
  ],
  execute: async (inputs) => {
    try {
      const ipStr = asString(inputs.ip, 'IP address', 128).trim();
      const maskStr = asString(inputs.mask, 'Subnet mask or prefix', 128).trim();
      const result = analyzeSubnet(ipStr, maskStr);
      const raw = [
        `IP: ${ipStr}`,
        `Network: ${result.network}/${result.prefix}`,
        result.broadcast ? `Broadcast: ${result.broadcast}` : null,
        `Subnet Mask: ${result.subnetMask}`,
        `Wildcard: ${result.wildcard}`,
        `Usable Hosts: ${result.hostCount}`,
        `Range: ${result.rangeStart} → ${result.rangeEnd}`,
        `Reverse DNS Zone: ${result.reverseZone}`,
        `Binary Address: ${result.binaryAddress}`,
      ].filter(Boolean).join('\n');
      return {
        success: true,
        summary: `${result.network}/${result.prefix} — ${result.hostCount} host(s)`,
        data: result,
        rawOutput: raw,
        items: [
          { label: 'Network', value: `${result.network}/${result.prefix}`, status: 'info' },
          ...(result.broadcast ? [{ label: 'Broadcast', value: result.broadcast, status: 'info' as const }] : []),
          { label: 'Subnet Mask', value: result.subnetMask, status: 'info' },
          { label: 'Wildcard Mask', value: result.wildcard, status: 'info' },
          { label: 'Range', value: `${result.rangeStart} → ${result.rangeEnd}`, status: 'info' },
        ],
      };
    } catch (error) {
      return {
        success: false,
        summary: error instanceof Error ? error.message : 'Invalid subnet input',
        data: {},
        rawOutput: `Error: ${error instanceof Error ? error.message : 'Invalid subnet input'}`,
      };
    }
  },
};

export const commonPortsTool: ToolDefinition = {
  id: 'common-ports',
  slug: 'common-ports',
  name: 'Common Port Reference',
  category: 'network',
  description: 'Quick reference for common network ports and their associated services. Search by port number or service name.',
  shortDescription: 'Reference guide for common network ports',
  tags: ['port', 'tcp', 'udp', 'service', 'reference', 'network'],
  difficulty: 'beginner',
  executionType: 'client',
  isFeatured: false,
  inputs: [
    { id: 'search', label: 'Search Port or Service', type: 'text', placeholder: 'e.g., 443, ssh, http...', helperText: 'Leave empty to show all common ports' },
  ],
  execute: async (inputs) => {
    const ports = [
      { port: 20, service: 'FTP Data', protocol: 'TCP', description: 'File Transfer Protocol data transfer' },
      { port: 21, service: 'FTP', protocol: 'TCP', description: 'File Transfer Protocol control' },
      { port: 22, service: 'SSH', protocol: 'TCP', description: 'Secure Shell' },
      { port: 23, service: 'Telnet', protocol: 'TCP', description: 'Unencrypted remote login' },
      { port: 25, service: 'SMTP', protocol: 'TCP', description: 'Simple Mail Transfer Protocol' },
      { port: 53, service: 'DNS', protocol: 'TCP/UDP', description: 'Domain Name System' },
      { port: 67, service: 'DHCP', protocol: 'UDP', description: 'DHCP Server' },
      { port: 68, service: 'DHCP', protocol: 'UDP', description: 'DHCP Client' },
      { port: 69, service: 'TFTP', protocol: 'UDP', description: 'Trivial File Transfer Protocol' },
      { port: 80, service: 'HTTP', protocol: 'TCP', description: 'Hypertext Transfer Protocol' },
      { port: 110, service: 'POP3', protocol: 'TCP', description: 'Post Office Protocol v3' },
      { port: 123, service: 'NTP', protocol: 'UDP', description: 'Network Time Protocol' },
      { port: 135, service: 'RPC', protocol: 'TCP', description: 'Microsoft RPC' },
      { port: 137, service: 'NetBIOS', protocol: 'UDP', description: 'NetBIOS Name Service' },
      { port: 139, service: 'NetBIOS', protocol: 'TCP', description: 'NetBIOS Session Service' },
      { port: 143, service: 'IMAP', protocol: 'TCP', description: 'Internet Message Access Protocol' },
      { port: 161, service: 'SNMP', protocol: 'UDP', description: 'Simple Network Management Protocol' },
      { port: 389, service: 'LDAP', protocol: 'TCP', description: 'Lightweight Directory Access Protocol' },
      { port: 443, service: 'HTTPS', protocol: 'TCP', description: 'HTTP over TLS/SSL' },
      { port: 445, service: 'SMB', protocol: 'TCP', description: 'Server Message Block' },
      { port: 465, service: 'SMTPS', protocol: 'TCP', description: 'SMTP over TLS' },
      { port: 514, service: 'Syslog', protocol: 'UDP', description: 'System Logging' },
      { port: 587, service: 'SMTP', protocol: 'TCP', description: 'SMTP mail submission' },
      { port: 636, service: 'LDAPS', protocol: 'TCP', description: 'LDAP over TLS' },
      { port: 993, service: 'IMAPS', protocol: 'TCP', description: 'IMAP over TLS' },
      { port: 995, service: 'POP3S', protocol: 'TCP', description: 'POP3 over TLS' },
      { port: 1433, service: 'MSSQL', protocol: 'TCP', description: 'Microsoft SQL Server' },
      { port: 1521, service: 'Oracle', protocol: 'TCP', description: 'Oracle Database' },
      { port: 2375, service: 'Docker', protocol: 'TCP', description: 'Docker Remote API (unencrypted)' },
      { port: 2376, service: 'Docker TLS', protocol: 'TCP', description: 'Docker Remote API over TLS' },
      { port: 3306, service: 'MySQL', protocol: 'TCP', description: 'MySQL Database' },
      { port: 3389, service: 'RDP', protocol: 'TCP', description: 'Remote Desktop Protocol' },
      { port: 5432, service: 'PostgreSQL', protocol: 'TCP', description: 'PostgreSQL Database' },
      { port: 5900, service: 'VNC', protocol: 'TCP', description: 'Virtual Network Computing' },
      { port: 5985, service: 'WinRM', protocol: 'TCP', description: 'Windows Remote Management (HTTP)' },
      { port: 5986, service: 'WinRM TLS', protocol: 'TCP', description: 'Windows Remote Management (HTTPS)' },
      { port: 6379, service: 'Redis', protocol: 'TCP', description: 'Redis In-Memory Data Store' },
      { port: 6443, service: 'Kubernetes API', protocol: 'TCP', description: 'Kubernetes API Server (HTTPS)' },
      { port: 8080, service: 'HTTP Alt', protocol: 'TCP', description: 'HTTP Alternate / Proxy' },
      { port: 8443, service: 'HTTPS Alt', protocol: 'TCP', description: 'HTTPS Alternate' },
      { port: 9092, service: 'Kafka', protocol: 'TCP', description: 'Apache Kafka Broker' },
      { port: 9200, service: 'Elasticsearch', protocol: 'TCP', description: 'Elasticsearch HTTP REST API' },
      { port: 27017, service: 'MongoDB', protocol: 'TCP', description: 'MongoDB Database' },
      { port: 51820, service: 'WireGuard', protocol: 'UDP', description: 'WireGuard VPN' },
    ];
    const search = optionalString(inputs.search).slice(0, 100).toLowerCase().trim();
    const filtered = search
      ? ports.filter(
          (p) =>
            p.port.toString().includes(search) ||
            p.service.toLowerCase().includes(search) ||
            p.description.toLowerCase().includes(search)
        )
      : ports;
    const raw = filtered.map((p) => `${p.port}\t${p.service}\t${p.protocol}\t${p.description}`).join('\n');
    return {
      success: true,
      summary: `Found ${filtered.length} port(s)`,
      data: { ports: filtered, total: filtered.length },
      rawOutput: raw,
      items: filtered.map((p) => ({
        label: `Port ${p.port}`,
        value: `${p.service} (${p.protocol}) — ${p.description}`,
        status: 'info' as const,
      })),
    };
  },
};

export const ipLookupTool: ToolDefinition = {
  id: 'ip-lookup',
  slug: 'ip-lookup',
  name: 'IP Geolocation & ASN Lookup',
  category: 'network',
  description: 'Lookup geographical location, ISP, ASN/BGP routing (RIPEstat RPKI), open ports and CVEs (Shodan InternetDB), and optional threat intelligence for any public IPv4/IPv6 address or domain.',
  shortDescription: 'Locate and identify IP/domain routing & exposure',
  tags: ['ip', 'geolocation', 'geo', 'isp', 'asn', 'bgp', 'rpki', 'shodan', 'network'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: true,
  inputs: [
    {
      id: 'ipOrDomain',
      label: 'IP Address or Domain',
      type: 'text',
      placeholder: 'e.g., 8.8.8.8 or google.com',
      required: true,
    },
  ],
  execute: async (inputs, context) => {
    const ipOrDomain = asString(inputs.ipOrDomain, 'IP address or domain', 2048).trim();
    try {
      const response = await fetch('/api/ip', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ipOrDomain }),
        signal: context?.signal,
      });

      let resData: IpApiResponse | null = null;
      try {
        resData = (await response.json()) as IpApiResponse;
      } catch {
        resData = null;
      }
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `IP Geolocation failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const items: ToolResultItem[] = [
        { label: 'Target Host', value: resData.input || ipOrDomain, status: 'info' },
        { label: 'Resolved IP', value: resData.ip || 'unknown', status: 'info' },
        { label: 'Country', value: `${resData.country || 'Unknown'} (${resData.countryCode || 'N/A'})`, status: 'info' },
        { label: 'City & Region', value: `${resData.city || 'Unknown'}, ${resData.region || 'Unknown'}`, status: 'info' },
        { label: 'ISP', value: resData.isp || 'unknown', status: 'info' },
        { label: 'ASN', value: resData.asn || 'unknown', status: 'info' },
        { label: 'Provider', value: resData.provider || 'unknown', status: 'info' },
        { label: 'Timestamp', value: resData.timestamp || 'N/A', status: 'info' },
        { label: 'Geo Precision', value: resData.precisionDisclaimer || 'Approximate', status: 'warn' },
      ];

      const findings: Finding[] = [];
      const extraRawSections: string[] = [];

      if (resData.bgp) {
        const rpki = resData.bgp.rpkiStatus || 'unknown';
        items.push({
          label: 'BGP Prefix (RIPEstat)',
          value: resData.bgp.prefix || 'N/A',
          status: 'info',
          details: resData.bgp.holder ? `Holder: ${resData.bgp.holder}` : undefined,
        });
        items.push({
          label: 'RPKI ROA Status',
          value: rpki,
          status: rpki === 'valid' ? 'pass' : rpki === 'invalid' ? 'fail' : 'warn',
        });
        extraRawSections.push(
          `BGP / RPKI (RIPEstat):\n  Prefix: ${resData.bgp.prefix || 'N/A'}\n  ASN: ${resData.bgp.asn || 'N/A'} (${resData.bgp.holder || 'N/A'})\n  RPKI Status: ${rpki}`
        );
        if (rpki === 'invalid') {
          findings.push({
            id: 'ip-rpki-invalid',
            title: 'BGP prefix has an invalid RPKI ROA state',
            severity: 'high',
            confidence: 'high',
            evidence: `RIPEstat reports RPKI status "invalid" for ${resData.bgp.prefix} (${resData.bgp.asn}).`,
            remediation: 'Inspect BGP route origination and update the RPKI Route Origin Authorization (ROA) record with your RIR.',
            source: 'ip-lookup',
            references: ['https://datatracker.ietf.org/doc/html/rfc6480'],
          });
        }
      }

      if (resData.internetDb) {
        const ports = resData.internetDb.ports ?? [];
        const vulns = resData.internetDb.vulns ?? [];
        const tags = resData.internetDb.tags ?? [];
        const hostnames = resData.internetDb.hostnames ?? [];
        items.push({
          label: 'Exposed Ports (InternetDB)',
          value: ports.length ? ports.join(', ') : 'None observed',
          status: ports.length ? 'warn' : 'pass',
        });
        if (tags.length) {
          items.push({ label: 'Shodan Tags', value: tags.join(', '), status: 'info' });
        }
        if (vulns.length) {
          items.push({
            label: 'Potential CVEs (InternetDB)',
            value: `${vulns.length} CVE(s): ${vulns.slice(0, 6).join(', ')}${vulns.length > 6 ? '...' : ''}`,
            status: 'fail',
          });
          findings.push({
            id: 'ip-internetdb-vulns',
            title: `Shodan InternetDB lists ${vulns.length} potential CVE(s) on ${resData.ip}`,
            severity: 'high',
            confidence: 'medium',
            evidence: `Open ports: [${ports.join(', ')}]. Associated CVEs: ${vulns.slice(0, 10).join(', ')}.`,
            remediation: 'Verify exposed service versions and patch confirmed vulnerabilities or restrict network access.',
            source: 'ip-lookup',
            references: ['https://internetdb.shodan.io/'],
          });
        }
        extraRawSections.push(
          `Shodan InternetDB (Passive Exposure):\n  Open Ports: ${ports.join(', ') || 'None'}\n  Hostnames: ${hostnames.join(', ') || 'None'}\n  Tags: ${tags.join(', ') || 'None'}\n  CVEs: ${vulns.join(', ') || 'None'}`
        );
      }

      const configuredProviders = resData.threatIntel?.configuredProviders ?? [];
      if (configuredProviders.length > 0) {
        items.push({
          label: 'Threat Intel Providers',
          value: configuredProviders.join(', '),
          status: 'info',
        });
        extraRawSections.push(`Configured Threat Intel Providers: ${configuredProviders.join(', ')}`);
      }

      const raw = `Input: ${resData.input}
Resolved IP: ${resData.ip}
----------------------------------------
Provider: ${resData.provider || 'N/A'}
Timestamp: ${resData.timestamp || 'N/A'}
Location Info:
  Country: ${resData.country} (${resData.countryCode})
  Region: ${resData.region}
  City: ${resData.city}
  ZIP/Postal Code: ${resData.zip || 'N/A'}
  Coordinates: ${resData.latitude}, ${resData.longitude}
  Timezone: ${resData.timezone}
Network Routing:
  ISP: ${resData.isp}
  Organization: ${resData.organization || 'N/A'}
  ASN: ${resData.asn}
Precision Disclaimer: ${resData.precisionDisclaimer || 'IP geolocation is approximate.'}
${extraRawSections.length ? `\n${extraRawSections.join('\n\n')}\n` : ''}`;

      return {
        success: true,
        summary: `Locate ${resData.ip} — ${resData.city || 'Unknown'}, ${resData.country || 'Unknown'}`,
        data: resData,
        rawOutput: raw,
        explanation: 'IP Geolocation & ASN Lookup combines ipwho.is geolocation with free RIPEstat BGP/RPKI routing validation and Shodan InternetDB passive exposure context (plus any configured optional threat-intel providers).',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to query IP Geolocation API',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const ipReputationCheckTool: ToolDefinition = {
  id: 'ip-reputation-check',
  slug: 'ip-reputation-check',
  name: 'IP & Indicator Reputation Check',
  category: 'network',
  description: 'Query configured threat-intelligence reputation providers (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX, GreyNoise) for an explicit verdict on an IP, domain, URL, or file hash.',
  shortDescription: 'Check IP, domain, URL, or hash reputation',
  tags: ['reputation', 'threat-intel', 'ip', 'virustotal', 'abuseipdb', 'urlhaus', 'otx', 'greynoise'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    {
      id: 'indicator',
      label: 'IP, Domain, URL, or Hash',
      type: 'text',
      placeholder: 'e.g., 8.8.8.8, example.com, or SHA-256 hash',
      required: true,
    },
    {
      id: 'type',
      label: 'Indicator Type',
      type: 'select',
      defaultValue: 'auto',
      options: [
        { label: 'Auto-detect', value: 'auto' },
        { label: 'IP Address', value: 'ip' },
        { label: 'Domain', value: 'domain' },
        { label: 'URL', value: 'url' },
        { label: 'Hash (MD5 / SHA-1 / SHA-256)', value: 'hash' },
      ],
    },
  ],
  execute: async (inputs, context) => {
    const indicator = asString(inputs.indicator, 'Indicator', 2048).trim();
    const rawType = optionalString(inputs.type, 'auto');
    const type: EnrichableIndicatorType =
      rawType === 'ip' || rawType === 'domain' || rawType === 'url' || rawType === 'hash'
        ? rawType
        : detectIndicatorType(indicator);

    try {
      const response = await fetch('/api/enrich', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicators: [{ type, value: indicator }] }),
        signal: context?.signal,
      });

      let data: EnrichmentResponse | null = null;
      try {
        data = (await response.json()) as EnrichmentResponse;
      } catch {
        data = null;
      }

      if (!response.ok || !data?.success) {
        const message =
          data?.errorCode === 'ENRICHMENT_NOT_CONFIGURED'
            ? 'No threat-intel provider API key is configured on this deployment (set VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, URLHAUS_AUTH_KEY, OTX_API_KEY, or GREYNOISE_API_KEY). For keyless IP exposure and BGP checks, use IP Geolocation & ASN Lookup.'
            : data?.message || data?.error || `Reputation check failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const result = data.results?.[0];
      if (!result) {
        const rejection = data.rejected?.[0]?.reason || 'Indicator was rejected or unsupported.';
        return {
          success: false,
          summary: rejection,
          data: { rejected: data.rejected ?? [] },
          rawOutput: `Rejected: ${rejection}`,
        };
      }

      const items: ToolResultItem[] = [
        { label: 'Indicator', value: `${result.type.toUpperCase()}: ${result.value}`, status: 'info' },
        { label: 'Aggregate Verdict', value: result.verdict.toUpperCase(), status: verdictStatus(result.verdict) },
        { label: 'Configured Providers', value: (data.configuredProviders ?? []).join(', ') || 'None', status: 'info' },
        ...result.sources.map((source) => ({
          label: source.provider,
          value: `${source.verdict.toUpperCase()} — ${source.error ?? source.detail}`,
          status: verdictStatus(source.verdict),
          ...(source.reference ? { details: source.reference } : {}),
        })),
      ];

      const findings: Finding[] = [];
      if (result.verdict === 'malicious' || result.verdict === 'suspicious') {
        findings.push({
          id: `reputation-${result.type}-${result.verdict}`,
          title: `${result.type.toUpperCase()} indicator flagged as ${result.verdict}`,
          severity: result.verdict === 'malicious' ? 'high' : 'medium',
          confidence: result.verdict === 'malicious' ? 'medium' : 'low',
          evidence: result.sources.map((s) => `${s.provider}: ${s.verdict} (${s.error ?? s.detail})`).join('; '),
          remediation: 'Correlate this indicator against internal telemetry, blocklists, and incident context before taking automated blocking action.',
          source: 'ip-reputation-check',
          references: result.sources.map((s) => s.reference).filter((ref): ref is string => Boolean(ref)),
        });
      }

      const rawOutput = [
        `Indicator: ${result.value} (${result.type.toUpperCase()})`,
        `Aggregate Verdict: ${result.verdict.toUpperCase()}`,
        `Providers: ${(data.configuredProviders ?? []).join(', ') || 'none'}`,
        '========================================',
        ...result.sources.map(
          (source) => `- ${source.provider}: ${source.verdict.toUpperCase()} — ${source.error ?? source.detail}${source.reference ? ` (${source.reference})` : ''}`
        ),
      ].join('\n');

      return {
        success: true,
        summary: `${result.value} — ${result.verdict.toUpperCase()} across ${result.sources.length} provider(s)`,
        data: { ...data, result },
        rawOutput,
        severity: result.verdict === 'malicious' ? 'high' : result.verdict === 'suspicious' ? 'medium' : 'info',
        explanation: 'Reputation lookups aggregate configured threat-intelligence feeds through the CyberKit server so your browser IP is not exposed directly to providers. Provider verdicts are signals, not definitive proof.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      const message = err instanceof Error ? err.message : 'API connection failed';
      return {
        success: false,
        summary: 'Failed to query Reputation API',
        data: {},
        rawOutput: `Error: ${message}`,
      };
    }
  },
};

export const networkTools: ToolDefinition[] = [
  cidrCalculatorTool,
  subnetCalculatorTool,
  commonPortsTool,
  ipLookupTool,
  ipReputationCheckTool,
];
