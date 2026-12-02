/**
 * Public HTTP API catalogue.
 *
 * CyberKit exposes a small JSON API for the capabilities that cannot run in the
 * browser (DNS resolution, TLS inspection, outbound fetches, reputation
 * providers). This module is the single source the `/docs` page renders and the
 * drift test compares against the real `route.ts` files, so a new endpoint
 * cannot ship undocumented.
 */

export interface ApiParameter {
  name: string;
  type: string;
  required: boolean;
  description: string;
}

export interface ApiEndpoint {
  /** Route path; must correspond to `src/app/api/<path>/route.ts`. */
  path: string;
  methods: string[];
  summary: string;
  parameters: ApiParameter[];
  /** Response fields worth naming; the payload also carries `success`. */
  returns: string[];
  notes: string[];
  /** Endpoint is throttled through the shared rate limiter. */
  rateLimited: boolean;
  /** Environment variables that must be set for the endpoint to answer. */
  requiresConfiguration?: string[];
  /** Copy-pasteable request body. */
  example: string;
}

export const apiEndpoints: ApiEndpoint[] = [
  {
    path: '/api/audit',
    methods: ['POST'],
    summary:
      'Runs the full website security audit in one request: response headers, TLS certificate, cookie flags, CORS, robots.txt, and security.txt, plus passive deep analysis on request.',
    parameters: [
      { name: 'url', type: 'string', required: true, description: 'Absolute http(s) URL of the target.' },
      {
        name: 'scanDepth',
        type: "'standard' | 'deep'",
        required: false,
        description:
          'Defaults to standard. Deep adds DNS mail posture, the TLS certificate matrix, external resource origins, CORS reflection probes, and optional standards files.',
      },
      {
        name: 'baseline',
        type: 'object',
        required: false,
        description:
          'Previous audit result used for the finding and snapshot diff. A baseline captured for another hostname or scan depth is reported as not comparable instead of as a regression.',
      },
    ],
    returns: [
      'target',
      'checks',
      'score',
      'grade',
      'findings',
      'comparison',
      'snapshotDiff',
      'dnsPosture',
      'tls',
      'resourceInventory',
      'corsProbes',
      'standardsFiles',
      'scanDepth',
      'deepChecks',
    ],
    notes: [
      'Private, loopback, link-local, and cloud metadata addresses are rejected before any request is made.',
      'Outbound requests share an absolute deadline; a target that trickles bytes cannot extend it.',
      'Deep mode reads fixed same-origin paths only: no port scan, directory fuzzing, subdomain brute force, or injection.',
      'Standards-file bodies are parsed on the server and never returned; the response reports presence and parse outcome.',
    ],
    rateLimited: true,
    example: JSON.stringify({ url: 'https://example.com', scanDepth: 'deep' }, null, 2),
  },
  {
    path: '/api/headers',
    methods: ['POST'],
    summary: 'Fetches a URL and grades the HTTP response security headers (HSTS, CSP, frame options, referrer policy, and friends).',
    parameters: [{ name: 'url', type: 'string', required: true, description: 'Absolute http(s) URL of the target.' }],
    returns: ['target', 'status', 'headers', 'findings', 'score'],
    notes: ['Redirects are followed within the outbound budget; the final URL is reported.'],
    rateLimited: true,
    example: JSON.stringify({ url: 'https://example.com' }, null, 2),
  },
  {
    path: '/api/cors',
    methods: ['POST'],
    summary: 'Probes the target with crafted Origin headers to classify its CORS policy, including credentialed wildcards.',
    parameters: [{ name: 'url', type: 'string', required: true, description: 'Absolute http(s) URL of the target.' }],
    returns: ['target', 'allowOrigin', 'allowCredentials', 'vary', 'findings'],
    notes: ['Only GET requests are issued; no preflight-mutating verbs are sent.'],
    rateLimited: true,
    example: JSON.stringify({ url: 'https://example.com' }, null, 2),
  },
  {
    path: '/api/robots',
    methods: ['POST'],
    summary: 'Retrieves robots.txt from the target origin and returns its text content, capped at 100000 bytes.',
    parameters: [{ name: 'url', type: 'string', required: true, description: 'Absolute http(s) URL; the origin is used.' }],
    returns: ['success', 'found', 'status', 'content'],
    notes: ['A missing robots.txt is reported as `found: false`, not as an error.', 'Responses above the cap return a short explanatory message instead of buffering the full body.'],
    rateLimited: true,
    example: JSON.stringify({ url: 'https://example.com' }, null, 2),
  },
  {
    path: '/api/security-txt',
    methods: ['POST'],
    summary: 'Checks standard security.txt locations and returns raw text plus parsed directives, capped at 50000 bytes.',
    parameters: [{ name: 'url', type: 'string', required: true, description: 'Absolute http(s) URL; the origin is used.' }],
    returns: ['success', 'found', 'message', 'path', 'content', 'directives'],
    notes: ['Checks the well-known location first, then the legacy root path.', 'Oversized files are skipped before parsing.'],
    rateLimited: true,
    example: JSON.stringify({ url: 'https://example.com' }, null, 2),
  },
  {
    path: '/api/dns',
    methods: ['POST'],
    summary: 'Resolves every supported record type for a hostname plus derived email controls (SPF, DMARC, DKIM hints).',
    parameters: [
      { name: 'hostname', type: 'string', required: true, description: 'Domain name without scheme or path.' },
    ],
    returns: ['hostname', 'partial', 'records', 'helpers', 'timestamp'],
    notes: [
      'Record types resolved: A, AAAA, MX, NS, TXT, CAA, SOA, PTR.',
      'Transient system resolver failures retry once against Cloudflare, Google, and Quad9 recursive DNS.',
      'Authoritative no-record responses (such as ENODATA) return empty values without marking the response partial. `partial: true` means a lookup still failed.',
      'RFC 7505 null MX answers include `nullMx: true` and mean the domain explicitly accepts no mail.',
    ],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com' }, null, 2),
  },
  {
    path: '/api/doh',
    methods: ['POST'],
    summary: 'Resolves a hostname through DNS-over-HTTPS, useful when local resolution is filtered or poisoned.',
    parameters: [
      { name: 'hostname', type: 'string', required: true, description: 'Domain name without scheme or path.' },
      { name: 'type', type: 'string', required: false, description: 'Single record type to resolve; omit to query all supported types.' },
    ],
    returns: ['hostname', 'status', 'answers', 'dnssecAuthenticated', 'truncated', 'confidence'],
    notes: ['`dnssecAuthenticated` mirrors the resolver AD bit; it is not an independent validation.'],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com', type: 'A' }, null, 2),
  },
  {
    path: '/api/rdap',
    methods: ['POST'],
    summary: 'Looks up registration data (registrar, status, events, nameservers) through RDAP.',
    parameters: [{ name: 'hostname', type: 'string', required: true, description: 'Registrable domain name.' }],
    returns: ['domainName', 'registrar', 'status', 'events', 'nameservers', 'notices'],
    notes: ['The RDAP bootstrap registry is fetched once and cached in-process.'],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com' }, null, 2),
  },
  {
    path: '/api/ssl',
    methods: ['POST'],
    summary: 'Inspects the TLS certificate chain of a host: subject, issuer, validity window, SANs, key type, and trust verdict.',
    parameters: [{ name: 'hostname', type: 'string', required: true, description: 'Hostname to connect to on port 443.' }],
    returns: ['hostname', 'issuer', 'subject', 'validFrom', 'validTo', 'san', 'keyType', 'findings'],
    notes: ['The connection is made to the resolved public address, not through a proxy.'],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com' }, null, 2),
  },
  {
    path: '/api/ip',
    methods: ['POST'],
    summary: 'Geolocates and attributes an IP address or domain: country, city, coordinates, timezone, ISP, and ASN.',
    parameters: [
      { name: 'ipOrDomain', type: 'string', required: true, description: 'IPv4, IPv6, or hostname.' },
    ],
    returns: ['query', 'country', 'city', 'latitude', 'longitude', 'timezone', 'isp', 'asn'],
    notes: ['A hostname is resolved first; the resolved address is what gets looked up.'],
    rateLimited: true,
    example: JSON.stringify({ ipOrDomain: '1.1.1.1' }, null, 2),
  },
  {
    path: '/api/cve',
    methods: ['POST'],
    summary: 'Searches the NVD catalogue and enriches matches with CISA KEV metadata.',
    parameters: [
      { name: 'query', type: 'string', required: true, description: 'Keyword, CVE id, or vendor/product string.' },
      { name: 'startIndex', type: 'number', required: false, description: 'Pagination offset, 0-2000. Defaults to 0.' },
      { name: 'resultsPerPage', type: 'number', required: false, description: 'Page size, 1-50. Defaults to 10.' },
      { name: 'severity', type: 'string', required: false, description: 'Severity filter, e.g. CRITICAL or HIGH.' },
      { name: 'kevOnly', type: 'boolean', required: false, description: 'Return only entries in the KEV catalogue.' },
      { name: 'ransomwareOnly', type: 'boolean', required: false, description: 'Return only entries with known ransomware use.' },
    ],
    returns: ['success', 'totalResults', 'results', 'cisaKev', 'providerStatus', 'vulnerabilities', 'kevCatalogAvailable', 'filters'],
    notes: [
      'NVD is required; KEV enrichment is best effort and never fails the request on its own.',
      'An unavailable NVD provider is reported as an error rather than an empty result set.',
    ],
    rateLimited: true,
    requiresConfiguration: ['NVD_API_KEY (optional, raises the NVD quota)'],
    example: JSON.stringify({ query: 'openssl', severity: 'CRITICAL', kevOnly: true }, null, 2),
  },
  {
    path: '/api/pwned-password',
    methods: ['POST'],
    summary: 'Completes a k-anonymity breach lookup: send the first five characters of a SHA-1 hash, receive the matching suffixes.',
    parameters: [
      { name: 'hashPrefix', type: 'string', required: true, description: 'Exactly five hexadecimal characters of the uppercase SHA-1 hash.' },
    ],
    returns: ['success', 'hashPrefix', 'range', 'matches', 'count'],
    notes: [
      'The plaintext password never leaves the browser; only the five-character prefix is transmitted.',
      'Responses are marked no-store so intermediaries cannot retain them.',
    ],
    rateLimited: true,
    example: JSON.stringify({ hashPrefix: '21BD1' }, null, 2),
  },
  {
    path: '/api/enrich',
    methods: ['GET', 'POST'],
    summary:
      'GET reports which reputation providers are configured and which indicator types are accepted. POST enriches a batch of indicators.',
    parameters: [
      { name: 'indicators', type: 'string[]', required: true, description: 'Indicator values to enrich (IPs, domains, URLs, hashes).' },
    ],
    returns: ['configured', 'providers', 'supportedTypes', 'results', 'maxIndicators'],
    notes: [
      'POST returns 503 with `ENRICHMENT_NOT_CONFIGURED` when no provider key is present.',
      'Batch size is capped; exceeding the cap returns `TOO_MANY_INDICATORS`.',
    ],
    rateLimited: true,
    requiresConfiguration: ['VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, or URLHAUS_AUTH_KEY'],
    example: JSON.stringify({ indicators: ['1.1.1.1', 'example.com'] }, null, 2),
  },
  {
    path: '/api/sync',
    methods: ['POST', 'PUT'],
    summary:
      'Optional encrypted Cloud Sync backup. POST reads a stored envelope; PUT replaces it, optionally guarded by a write token.',
    parameters: [
      { name: 'syncId', type: 'string', required: true, description: 'Client-chosen backup identifier, at least eight characters.' },
      { name: 'envelope', type: 'object', required: true, description: 'PUT only. Opaque client-encrypted payload.' },
      { name: 'writeToken', type: 'string', required: false, description: 'PUT only. Required to replace an existing backup.' },
    ],
    returns: ['success', 'syncId', 'found', 'expired', 'envelope', 'updatedAt', 'created', 'syncedAt', 'expiresAt', 'version'],
    notes: [
      'The server never sees plaintext: encryption and decryption happen in the browser.',
      'Requires an Upstash Redis instance; without it the endpoint reports itself unconfigured.',
    ],
    rateLimited: true,
    requiresConfiguration: ['UPSTASH_REDIS_REST_URL', 'UPSTASH_REDIS_REST_TOKEN'],
    example: JSON.stringify({ syncId: 'a1b2c3d4e5f6' }, null, 2),
  },
  {
    path: '/api/health',
    methods: ['GET'],
    summary: 'Readiness probe reporting which optional providers and capabilities are configured and reachable.',
    parameters: [],
    returns: ['status', 'providers', 'timestamp'],
    notes: [
      'Always answers 200 so a load balancer keeps the instance in rotation during partial degradation.',
      'Redis and Cloud Sync flags require both Upstash credentials and a working Redis connection. NVD reports whether its optional quota key is configured; CVE lookup works without it.',
      'AbuseIPDB, Shodan, VirusTotal, and URLhaus flags describe key configuration, not provider reachability, to avoid spending quota.',
    ],
    rateLimited: false,
    example: '',
  },
];

/** Grouped for the docs page: read-only probes versus request-issuing endpoints. */
export const apiGroups: Array<{ id: string; title: string; description: string; paths: string[] }> = [
  {
    id: 'recon',
    title: 'Reconnaissance',
    description: 'Endpoints that resolve, fetch, or attribute a target.',
    paths: ['/api/audit', '/api/headers', '/api/cors', '/api/robots', '/api/security-txt', '/api/dns', '/api/doh', '/api/rdap', '/api/ssl', '/api/ip'],
  },
  {
    id: 'intel',
    title: 'Threat intelligence',
    description: 'Endpoints that consult external reputation and vulnerability catalogues.',
    paths: ['/api/cve', '/api/enrich', '/api/pwned-password'],
  },
  {
    id: 'platform',
    title: 'Platform',
    description: 'Operational endpoints: health probing and optional encrypted backup.',
    paths: ['/api/sync', '/api/health'],
  },
];

export function getApiEndpoint(path: string) {
  return apiEndpoints.find((endpoint) => endpoint.path === path);
}
