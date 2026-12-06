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
    returns: ['url', 'status', 'headers', 'findings', 'score', 'grade', 'isValid'],
    notes: ['Redirects are followed within the outbound budget; the final URL is reported.', '`isValid` validates header values rather than presence alone.'],
    rateLimited: true,
    example: JSON.stringify({ url: 'https://example.com' }, null, 2),
  },
  {
    path: '/api/cors',
    methods: ['POST'],
    summary: 'Probes the target with crafted untrusted and null Origin headers to classify its CORS policy, including credentialed reflection and wildcards.',
    parameters: [{ name: 'url', type: 'string', required: true, description: 'Absolute http(s) URL of the target.' }],
    returns: ['url', 'maliciousOriginTest', 'nullOriginTest', 'wildcardTest', 'findings', 'vulnerabilityLevel'],
    notes: ['Only GET requests are issued; no preflight-mutating verbs are sent.', 'Both an arbitrary untrusted origin and the `null` origin are tested independently.'],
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
    summary: 'Resolves every supported record type for a hostname plus derived email controls (SPF, DMARC, DKIM, MTA-STS, BIMI) and optional FCrDNS verification.',
    parameters: [
      { name: 'hostname', type: 'string', required: true, description: 'Domain name without scheme or path.' },
      { name: 'includeCname', type: 'boolean', required: false, description: 'Include CNAME lookup alongside standard records (defaults to true).' },
      { name: 'includeFcrdns', type: 'boolean', required: false, description: 'Perform Forward-Confirmed Reverse DNS verification for resolved IPs.' },
    ],
    returns: ['hostname', 'partial', 'records', 'helpers', 'fcrdns', 'timestamp'],
    notes: [
      'Record types resolved: A, AAAA, CNAME, MX, NS, TXT, CAA, SOA, PTR.',
      'Email authentication helpers inspect SPF, DMARC, common DKIM selectors, MTA-STS (_mta-sts), and BIMI (default._bimi).',
      'Transient system resolver failures retry once against Cloudflare, Google, and Quad9 recursive DNS.',
      'Authoritative no-record responses (such as ENODATA) return empty values without marking the response partial. `partial: true` means a lookup still failed.',
      'RFC 7505 null MX answers include `nullMx: true` and mean the domain explicitly accepts no mail.',
    ],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com', includeCname: true, includeFcrdns: false }, null, 2),
  },
  {
    path: '/api/doh',
    methods: ['POST'],
    summary: 'Resolves a hostname through DNS-over-HTTPS with optional multi-resolver propagation consensus across Cloudflare, Google, and Quad9.',
    parameters: [
      { name: 'hostname', type: 'string', required: true, description: 'Domain name without scheme or path.' },
      { name: 'type', type: 'string', required: false, description: 'Record type (A, AAAA, CNAME, MX, TXT, NS, CAA, SOA). Defaults to A.' },
      { name: 'includePropagation', type: 'boolean', required: false, description: 'Query Cloudflare (1.1.1.1), Google (8.8.8.8), and Quad9 (9.9.9.9) in parallel to check global DNS propagation.' },
    ],
    returns: ['hostname', 'status', 'answers', 'dnssecAuthenticated', 'truncated', 'confidence', 'propagation'],
    notes: [
      '`dnssecAuthenticated` mirrors the resolver AD bit; it is not an independent cryptographic validation.',
      'Multi-resolver propagation requires zero API keys and detects split-horizon or inconsistent records.',
    ],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com', type: 'A', includePropagation: true }, null, 2),
  },
  {
    path: '/api/rdap',
    methods: ['POST'],
    summary: 'Looks up registration data (registrar, network/ASN handle, CIDR, status, events, nameservers) for domains, IP addresses, or ASNs through IANA RDAP.',
    parameters: [{ name: 'hostname', type: 'string', required: true, description: 'Registrable domain name, IPv4/IPv6 address, or ASN (e.g. AS13335).' }],
    returns: ['targetType', 'domainName', 'handle', 'name', 'cidr', 'registrar', 'status', 'events', 'nameservers', 'notices'],
    notes: ['IANA RDAP bootstrap registries (DNS, IPv4, IPv6, ASN) are cached in-process and require no API key.'],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com' }, null, 2),
  },
  {
    path: '/api/ssl',
    methods: ['POST'],
    summary: 'Inspects the TLS certificate chain of a host: subject, issuer, validity window, SANs, key type, protocol, and trust verdict.',
    parameters: [
      { name: 'hostname', type: 'string', required: true, description: 'Hostname to inspect.' },
      { name: 'port', type: 'number', required: false, description: 'Allowlisted TLS port (defaults to 443).' },
    ],
    returns: ['hostname', 'port', 'issuer', 'subject', 'validFrom', 'validTo', 'san', 'keyType', 'protocol', 'findings'],
    notes: ['The connection is made to the resolved public address, not through a proxy.', 'Custom ports must appear in CYBERKIT_ALLOWED_OUTBOUND_PORTS.'],
    rateLimited: true,
    example: JSON.stringify({ hostname: 'example.com', port: 443 }, null, 2),
  },
  {
    path: '/api/ip',
    methods: ['POST'],
    summary: 'Attributes an IP address or domain with HTTPS geolocation (ipwho.is), exposed ports/CVEs (Shodan InternetDB), and BGP/RPKI routing status (RIPEstat).',
    parameters: [
      { name: 'ipOrDomain', type: 'string', required: true, description: 'IPv4, IPv6, or hostname.' },
    ],
    returns: ['query', 'country', 'city', 'latitude', 'longitude', 'timezone', 'isp', 'asn', 'internetDb', 'bgpRpki'],
    notes: [
      'A hostname is resolved first; the resolved public address is what gets looked up.',
      'Shodan InternetDB (open ports, CVEs, CPEs, tags) and RIPEstat (BGP prefix, RPKI ROA validity) work automatically with zero API keys.',
    ],
    rateLimited: true,
    example: JSON.stringify({ ipOrDomain: '1.1.1.1' }, null, 2),
  },
  {
    path: '/api/cve',
    methods: ['POST'],
    summary: 'Searches the NVD catalogue and enriches matches with CISA KEV metadata, FIRST EPSS exploitation probability, and OSV.dev affected packages.',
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
      'NVD is required; CISA KEV, FIRST EPSS (30-day exploitation probability), and OSV.dev (affected packages for direct CVE IDs) are zero-key best-effort enrichments.',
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
      'GET reports which reputation providers are configured and which indicator types are accepted. POST enriches a batch of typed indicators.',
    parameters: [
      { name: 'indicators', type: 'Array<{ type: "ip" | "domain" | "url" | "hash"; value: string }>', required: true, description: 'Typed indicator objects to enrich.' },
    ],
    returns: ['configured', 'providers', 'configuredProviders', 'supportedTypes', 'results', 'rejected', 'maxIndicators'],
    notes: [
      'POST returns 503 with `ENRICHMENT_NOT_CONFIGURED` when no optional provider key is present.',
      'Batch size is capped at 25 indicators; exceeding the cap returns `TOO_MANY_INDICATORS`.',
      'Supports VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX, and GreyNoise Community.',
    ],
    rateLimited: true,
    requiresConfiguration: ['VIRUSTOTAL_API_KEY, ABUSEIPDB_API_KEY, URLHAUS_AUTH_KEY, OTX_API_KEY, or GREYNOISE_API_KEY'],
    example: JSON.stringify(
      { indicators: [{ type: 'ip', value: '1.1.1.1' }, { type: 'domain', value: 'example.com' }] },
      null,
      2
    ),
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
    path: '/api/share',
    methods: ['GET', 'POST', 'DELETE'],
    summary:
      'Encrypted report sharing. GET fetches a ciphertext envelope by ID; POST creates one from a browser-encrypted payload and returns a one-time deleteToken; DELETE revokes it.',
    parameters: [
      { name: 'id', type: 'string', required: true, description: 'Share ID from the public URL (query param on GET/DELETE). The decryption key is never sent to the server.' },
      { name: 'x-share-delete-token', type: 'string', required: false, description: 'DELETE only (required header). Capability token returned once on POST to authorize revocation.' },
    ],
    returns: ['success', 'id', 'envelope', 'deleteToken', 'expiresAt', 'version'],
    notes: [
      'Encryption and decryption happen in the browser under AES-256-GCM; the server stores only ciphertext, IV, salt, timestamp, and a SHA-256 hash of the deleteToken.',
      'The decryption key lives in the URL fragment after #key=, which browsers never transmit in a request.',
      'Generated links expire after 7 days and can be revoked early with the creator deleteToken.',
    ],
    rateLimited: true,
    example: JSON.stringify({ envelope: { version: 1, ciphertext: '...', iv: '...', salt: '...', timestamp: '2026-12-06T00:00:00Z' } }, null, 2),
  },
  {
    path: '/api/watchlist',
    methods: ['GET', 'POST'],
    summary:
      'Browser-owned watchlist sync. GET returns the server-side copy by watch ID header; POST saves a normalized watchlist state.',
    parameters: [
      { name: 'x-watch-id', type: 'string', required: true, description: 'Capability token generated by the browser. The server stores only its hash.' },
      { name: 'state', type: 'object', required: true, description: 'POST only. Watchlist state to persist.' },
    ],
    returns: ['success', 'state', 'storage', 'updatedAt'],
    notes: [
      'The watch ID travels in a header, never the query string or body, so it cannot leak through referrer, logs, or caches.',
      'Without Redis the in-memory fallback is process-local; scheduled re-audits across instances need Upstash.',
    ],
    rateLimited: true,
    example: JSON.stringify({ state: { version: 1, targets: [] } }, null, 2),
  },
  {
    path: '/api/watchlist/run',
    methods: ['POST'],
    summary:
      'Runs due watchlist targets in-process through the single audit implementation, either for one watchlist (via x-watch-id header) or as a CRON_SECRET-authenticated sweep.',
    parameters: [
      { name: 'x-watch-id', type: 'string', required: false, description: 'Header identifying the watchlist to run. Omit only for an authorized scheduled sweep.' },
      { name: 'Authorization', type: 'string', required: false, description: 'Bearer <CRON_SECRET> header required for anonymous sweeps in production (or whenever CRON_SECRET is set).' },
      { name: 'targetId', type: 'string', required: false, description: 'Optional target ID to run immediately.' },
    ],
    returns: ['success', 'storage', 'ran', 'results', 'updatedAt'],
    notes: [
      'Each target is audited directly in-process via runAuditForTarget — zero HTTP loopback self-calls.',
      'Watch IDs are accepted strictly via the `x-watch-id` header, never in the JSON body or query string.',
      'Scheduled sweeps require `Authorization: Bearer <CRON_SECRET>` in production to prevent unauthenticated scan triggers.',
    ],
    rateLimited: true,
    requiresConfiguration: ['CRON_SECRET (required in production for scheduled anonymous sweeps)'],
    example: JSON.stringify({ targetId: 't-abc' }, null, 2),
  },
  {
    path: '/api/health',
    methods: ['GET'],
    summary: 'Readiness probe reporting configured optional providers, Redis connectivity (cached for 15s), and built-in zero-key APIs.',
    parameters: [],
    returns: ['status', 'providers', 'timestamp'],
    notes: [
      'Always answers 200 so a load balancer keeps the instance in rotation during partial degradation.',
      'Redis health checks are cached for 15 seconds so frequent load-balancer probes do not exhaust Upstash request quotas.',
      'Reports both optional API-key providers (NVD, AbuseIPDB, Shodan, VirusTotal, URLhaus, OTX, GreyNoise) and zero-key free APIs (Shodan InternetDB, FIRST EPSS, OSV.dev, Cloudflare DoH, RIPEstat, IANA RDAP).',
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
    description: 'Encrypted sync and sharing, watchlist sync and scheduled re-audit, and health probing.',
    paths: ['/api/sync', '/api/share', '/api/watchlist', '/api/watchlist/run', '/api/health'],
  },
];

export function getApiEndpoint(path: string) {
  return apiEndpoints.find((endpoint) => endpoint.path === path);
}
