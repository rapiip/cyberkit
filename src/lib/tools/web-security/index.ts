import type { Finding, ToolDefinition, ToolResultItem } from '../types';
import { asString } from '../validation';

interface HeaderAnalysisItem {
  name: string;
  isPresent: boolean;
  isValid?: boolean;
  value: string | null;
  severity: 'critical' | 'high' | 'medium' | 'low';
  description: string;
  recommendation: string;
}

interface HeaderApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  url?: string;
  status?: number;
  statusText?: string;
  headers?: Record<string, string>;
  securityHeadersAnalysis?: HeaderAnalysisItem[];
  summary?: { score: number; passedCount: number; failedCount: number };
}

interface SslFinding {
  rule: string;
  impact: string;
  scoreDeduction: number;
}

interface SslApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  hostname?: string;
  validTo?: string;
  validFrom?: string;
  audit?: {
    grade?: string;
    score?: number;
    findings?: SslFinding[];
    safetyRatings?: Record<string, 'pass' | 'warn' | 'fail'>;
  };
  protocol?: string;
  cipher?: { name?: string; version?: string; standardName?: string } | null;
  isExpired?: boolean;
  daysRemaining?: number;
  bits?: number;
  keyType?: string;
  asn1Curve?: string | null;
  nistCurve?: string | null;
  sigalg?: string;
  ca?: boolean;
  isSelfSigned?: boolean;
  subject?: { CN?: string; O?: string };
  issuer?: { CN?: string; O?: string };
  serialNumber?: string;
  fingerprint?: string;
  fingerprint256?: string;
  subjectaltname?: string | null;
  ocspUrls?: string[];
  caIssuers?: string[];
}

interface CorsProbeResponse {
  status?: number;
  allowOrigin?: string | null;
  allowCredentials?: boolean;
}

interface CorsApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  url?: string;
  vulnerabilityLevel?: 'critical' | 'high' | 'medium' | 'low' | 'info';
  maliciousOriginTest?: CorsProbeResponse;
  nullOriginTest?: CorsProbeResponse;
  wildcardTest?: CorsProbeResponse;
  findings?: string[];
}

interface RobotsApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  found?: boolean;
  content?: string;
}

interface SecurityTxtApiResponse extends Record<string, unknown> {
  success: boolean;
  error?: string;
  message?: string;
  found?: boolean;
  expired?: boolean;
  path?: string;
  content?: string;
  directives?: Record<string, string[]>;
}

function getErrorMessage(error: unknown) {
  return error instanceof Error ? error.message : 'API connection failed';
}

async function parseJsonSafe<T>(response: Response): Promise<T | null> {
  try {
    return (await response.json()) as T;
  } catch {
    return null;
  }
}

export const urlAnalyzerTool: ToolDefinition = {
  id: 'url-analyzer',
  slug: 'url-analyzer',
  name: 'URL Analyzer',
  category: 'web-security',
  description: 'Parse and analyze URL components including protocol, hostname, port, path, query parameters, and fragment. Detects potential security issues in URLs.',
  shortDescription: 'Parse and analyze URL components',
  tags: ['url', 'parse', 'analyze', 'web', 'security'],
  difficulty: 'beginner',
  executionType: 'client',
  isFeatured: true,
  inputs: [
    { id: 'url', label: 'URL', type: 'url', placeholder: 'https://example.com/path?key=value#section', required: true },
  ],
  execute: async (inputs) => {
    const urlStr = asString(inputs.url, 'URL', 20_000).trim();
    try {
      const url = new URL(urlStr);
      const params: Record<string, string | string[]> = {};
      const duplicateParams: string[] = [];
      let totalParamPairs = 0;

      url.searchParams.forEach((value, key) => {
        totalParamPairs += 1;
        if (Object.hasOwn(params, key)) {
          const existing = params[key];
          if (Array.isArray(existing)) {
            existing.push(value);
          } else {
            params[key] = [existing, value];
            duplicateParams.push(key);
          }
        } else {
          params[key] = value;
        }
      });

      const warnings: string[] = [];
      const findings: Finding[] = [];
      if (url.protocol === 'http:') {
        warnings.push('Using unencrypted HTTP');
        findings.push({
          id: 'url-insecure-http',
          title: 'URL uses unencrypted HTTP scheme',
          severity: 'medium',
          confidence: 'high',
          evidence: `URL protocol is ${url.protocol}.`,
          remediation: 'Use https:// to protect data in transit.',
          source: 'url-analyzer',
          references: ['https://owasp.org/www-project-top-ten/'],
        });
      }
      if (url.username || url.password) {
        warnings.push('Contains embedded credentials in URL');
        findings.push({
          id: 'url-embedded-credentials',
          title: 'URL embeds userinfo credentials',
          severity: 'high',
          confidence: 'high',
          evidence: `Userinfo component present for host ${url.hostname}.`,
          remediation: 'Remove credentials from URLs and pass them via Authorization headers instead.',
          source: 'url-analyzer',
          references: ['https://datatracker.ietf.org/doc/html/rfc3986#section-3.2.1'],
        });
      }
      if (url.port && !['80', '443', ''].includes(url.port)) {
        warnings.push(`Non-standard port: ${url.port}`);
      }
      if (totalParamPairs > 10) {
        warnings.push(`High number of query parameters: ${totalParamPairs}`);
      }
      if (duplicateParams.length > 0) {
        warnings.push(`Duplicate query parameter(s) detected (potential HTTP Parameter Pollution): ${duplicateParams.join(', ')}`);
        findings.push({
          id: 'url-duplicate-params',
          title: 'Duplicate query parameters (HTTP Parameter Pollution indicator)',
          severity: 'low',
          confidence: 'medium',
          evidence: `Repeated parameter keys: ${duplicateParams.join(', ')}.`,
          remediation: 'Ensure backend parsers reject or unambiguously handle duplicate parameter names.',
          source: 'url-analyzer',
          references: ['https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution'],
        });
      }

      let decodedForScan = urlStr;
      try {
        decodedForScan = decodeURIComponent(urlStr);
      } catch {
        // Keep raw URL when percent-encoding is malformed.
      }
      const xssPatterns = [
        /<\s*script\b/i,
        /\bjavascript:/i,
        /\bvbscript:/i,
        /\bdata:\s*text\/html/i,
        /\bon(?:error|load|click|mouseover|focus|blur|submit|input|change|keydown|keyup)\s*=/i,
      ];
      if (xssPatterns.some((pattern) => pattern.test(decodedForScan))) {
        warnings.push('Potential XSS / dangerous script payload detected in URL');
        findings.push({
          id: 'url-xss-pattern',
          title: 'Potential XSS or active script payload in URL',
          severity: 'high',
          confidence: 'medium',
          evidence: 'URL contains script tag, javascript:/vbscript:/data:text/html scheme, or inline DOM event handler.',
          remediation: 'Validate and contextually encode URL parameters before reflecting or navigating to them.',
          source: 'url-analyzer',
          references: ['https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'],
        });
      }

      const raw = `URL: ${urlStr}\nProtocol: ${url.protocol}\nHostname: ${url.hostname}\nPort: ${url.port || 'default'}\nPath: ${url.pathname}\nQuery: ${url.search}\nFragment: ${url.hash}\nParams: ${JSON.stringify(params, null, 2)}\nWarnings: ${warnings.length > 0 ? warnings.join('; ') : 'None'}`;
      return {
        success: true,
        summary: `${url.hostname} — ${warnings.length} warning(s)`,
        data: {
          protocol: url.protocol,
          hostname: url.hostname,
          port: url.port,
          pathname: url.pathname,
          search: url.search,
          hash: url.hash,
          params,
          duplicateParams,
          warnings,
        },
        rawOutput: raw,
        findings,
        items: [
          { label: 'Protocol', value: url.protocol, status: url.protocol === 'https:' ? 'pass' : 'warn' },
          { label: 'Hostname', value: url.hostname, status: 'info' },
          { label: 'Port', value: url.port || 'default', status: 'info' },
          { label: 'Path', value: url.pathname, status: 'info' },
          { label: 'Parameters', value: `${totalParamPairs} param(s)`, status: duplicateParams.length ? 'warn' : 'info' },
          { label: 'Fragment', value: url.hash || 'none', status: 'info' },
          ...warnings.map((w) => ({ label: 'Warning', value: w, status: 'warn' as const })),
        ],
      };
    } catch {
      return { success: false, summary: 'Invalid URL', data: {}, rawOutput: 'Error: Could not parse URL' };
    }
  },
};

export const cspGeneratorTool: ToolDefinition = {
  id: 'csp-generator',
  slug: 'csp-generator',
  name: 'CSP Generator',
  category: 'web-security',
  description: 'Generate Content Security Policy headers with a visual builder. Select allowed sources for scripts, styles, images, and other resources.',
  shortDescription: 'Build Content Security Policy headers',
  tags: ['csp', 'content-security-policy', 'header', 'security', 'xss'],
  difficulty: 'intermediate',
  executionType: 'client',
  isFeatured: false,
  inputs: [
    { id: 'defaultSrc', label: 'default-src', type: 'text', placeholder: "'self'", defaultValue: "'self'" },
    { id: 'scriptSrc', label: 'script-src', type: 'text', placeholder: "'self' https://cdn.example.com", defaultValue: "'self'" },
    { id: 'styleSrc', label: 'style-src', type: 'text', placeholder: "'self' 'unsafe-inline'", defaultValue: "'self' 'unsafe-inline'" },
    { id: 'imgSrc', label: 'img-src', type: 'text', placeholder: "'self' data: https:", defaultValue: "'self' data:" },
    { id: 'fontSrc', label: 'font-src', type: 'text', placeholder: "'self' https://fonts.gstatic.com", defaultValue: "'self'" },
    { id: 'connectSrc', label: 'connect-src', type: 'text', placeholder: "'self'", defaultValue: "'self'" },
    { id: 'frameSrc', label: 'frame-src', type: 'text', placeholder: "'none'", defaultValue: "'none'" },
    { id: 'objectSrc', label: 'object-src', type: 'text', placeholder: "'none'", defaultValue: "'none'" },
    { id: 'upgradeInsecure', label: 'Upgrade Insecure Requests', type: 'checkbox', defaultValue: true },
    { id: 'blockMixed', label: 'Block All Mixed Content (legacy)', type: 'checkbox', defaultValue: false },
  ],
  execute: async (inputs) => {
    const sourceInputs = ['defaultSrc', 'scriptSrc', 'styleSrc', 'imgSrc', 'fontSrc', 'connectSrc', 'frameSrc', 'objectSrc'];
    for (const key of sourceInputs) {
      if (typeof inputs[key] === 'string' && inputs[key].length > 5000) {
        return { success: false, summary: `${key} is too long`, data: {}, rawOutput: `Error: ${key} is too long` };
      }
    }
    const directives: string[] = [];
    let validationError: string | undefined;
    const addDirective = (name: string, value: string | unknown) => {
      const v = typeof value === 'string' ? value.trim() : '';
      if (!v) return;
      if (/[;<>"\r\n]/.test(v)) {
        validationError = `${name} contains a forbidden delimiter or markup character.`;
        return;
      }
      const sources = v.split(/\s+/);
      if (sources.some((source) => {
        if (/^'(?:self|none|unsafe-inline|unsafe-eval|strict-dynamic|report-sample|wasm-unsafe-eval|unsafe-hashes)'$/.test(source)) return false;
        if (/^'(?:nonce-[A-Za-z0-9+/_=-]+|sha(?:256|384|512)-[A-Za-z0-9+/=]+)'$/.test(source)) return false;
        if (/^(?:https?|wss?):$|^(?:data|blob|filesystem):$|^\*$/.test(source)) return false;
        if (/^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?\/\/[^\s;<>"']+$/.test(source)) return false;
        if (/^(?:[a-zA-Z0-9*-]+\.)*[a-zA-Z0-9*-]+(?::\d+)?(?:\/[^\s;<>"']*)?$/.test(source)) return false;
        if (/^\[(?:[a-fA-F0-9:]+)\](?::\d+)?(?:\/[^\s;<>"']*)?$/.test(source)) return false;
        return true;
      })) {
        validationError = `${name} contains an invalid CSP source expression.`;
        return;
      }
      directives.push(`${name} ${sources.join(' ')}`);
    };
    addDirective('default-src', inputs.defaultSrc);
    addDirective('script-src', inputs.scriptSrc);
    addDirective('style-src', inputs.styleSrc);
    addDirective('img-src', inputs.imgSrc);
    addDirective('font-src', inputs.fontSrc);
    addDirective('connect-src', inputs.connectSrc);
    addDirective('frame-src', inputs.frameSrc);
    addDirective('object-src', inputs.objectSrc);
    if (validationError) return { success: false, summary: validationError, data: {}, rawOutput: `Error: ${validationError}` };
    if (inputs.upgradeInsecure) directives.push('upgrade-insecure-requests');
    if (inputs.blockMixed) directives.push('block-all-mixed-content');
    const csp = directives.join('; ');
    const raw = `Content-Security-Policy: ${csp}\n\n<!-- HTML meta tag -->\n<meta http-equiv="Content-Security-Policy" content="${csp}">`;
    return { success: true, summary: `CSP with ${directives.length} directives`, data: { csp, directives }, rawOutput: raw };
  },
};

export const httpHeaderCheckerTool: ToolDefinition = {
  id: 'http-header-checker',
  slug: 'http-header-checker',
  name: 'HTTP Header Checker',
  category: 'web-security',
  description: 'Analyze HTTP headers of any website in real-time. Detects active response headers, evaluates missing security headers, and scores overall safety configuration.',
  shortDescription: 'Audit response and security headers',
  tags: ['headers', 'http', 'security-headers', 'audit', 'csp'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: true,
  inputs: [
    { id: 'url', label: 'URL or Hostname', type: 'text', placeholder: 'e.g., github.com', required: true },
  ],
  execute: async (inputs, context) => {
    const url = asString(inputs.url, 'URL or hostname', 2048).trim();
    try {
      const response = await fetch('/api/headers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<HeaderApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `Header analysis failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const rawHeaders = Object.entries(resData.headers || {})
        .map(([k, v]) => `${k}: ${v}`)
        .join('\n');

      const items: ToolResultItem[] = [];
      const findings: Finding[] = [];
      const analysis = resData.securityHeadersAnalysis || [];
      analysis.forEach((a) => {
        const valid = a.isPresent && a.isValid !== false;
        items.push({
          label: a.name,
          value: a.isPresent ? (valid ? a.value || '' : `${a.value || ''} (Weak/Invalid)`) : 'MISSING (Unsafe)',
          status: valid
            ? 'pass'
            : a.severity === 'critical' || a.severity === 'high'
              ? 'fail'
              : 'warn',
          details: valid ? a.description : `Recommendation: ${a.recommendation}`,
        });
        if (!valid) {
          findings.push({
            id: `header-${a.name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
            title: a.isPresent ? `Weak or invalid ${a.name} header` : `Missing ${a.name} security header`,
            severity: a.severity,
            confidence: 'high',
            evidence: a.isPresent ? `${a.name}: ${a.value}` : `${a.name} was absent on ${resData.url}.`,
            remediation: a.recommendation,
            source: 'http-header-checker',
            references: ['https://owasp.org/www-project-secure-headers/'],
          });
        }
      });

      return {
        success: true,
        summary: `Score: ${resData.summary?.score ?? 0}/100 — ${resData.summary?.passedCount ?? 0} of ${(resData.summary?.passedCount ?? 0) + (resData.summary?.failedCount ?? 0)} headers valid`,
        data: resData,
        rawOutput: `URL Scanned: ${resData.url}\nHTTP Status: ${resData.status} ${resData.statusText}\n\n[Security Header Analysis]\n` +
          analysis.map((a) => `${a.name}: ${a.isPresent ? (a.isValid === false ? 'WEAK' : 'OK') : 'MISSING'} (${a.isPresent ? a.value : a.recommendation})`).join('\n') +
          `\n\n[All Response Headers]\n${rawHeaders}`,
        explanation: 'HTTP response headers are crucial to configuring a secure environment. Missing or weak security headers like Content-Security-Policy (CSP) and HSTS leave websites vulnerable to XSS, Clickjacking, and Session Hijacking.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      return {
        success: false,
        summary: 'Failed to contact Header Checker API',
        data: {},
        rawOutput: `Error: ${getErrorMessage(err)}`,
      };
    }
  },
};

export const sslCheckerTool: ToolDefinition = {
  id: 'ssl-checker',
  slug: 'ssl-checker',
  name: 'SSL/TLS Cryptographic Auditor',
  category: 'web-security',
  description: 'Inspect a server\'s active SSL/TLS configuration, certificate attributes, negotiated protocol version, and cryptographic cipher. Evaluates trust, cipher safety, signature strength, and overall compliance.',
  shortDescription: 'Audit SSL/TLS certificate and connection security',
  tags: ['ssl', 'tls', 'certificate', 'https', 'expiry', 'audit', 'cryptography'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: true,
  inputs: [
    { id: 'hostname', label: 'Hostname or URL', type: 'text', placeholder: 'e.g., google.com', required: true },
  ],
  execute: async (inputs, context) => {
    const hostname = asString(inputs.hostname, 'Hostname', 2048).trim();
    try {
      const response = await fetch('/api/ssl', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ hostname }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<SslApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `SSL Cryptographic Audit failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const validToDate = new Date(resData.validTo || Date.now());
      const validFromDate = new Date(resData.validFrom || Date.now());
      const audit = resData.audit || {};
      const ratings = audit.safetyRatings || {};
      const keyLabel = resData.keyType || resData.nistCurve || resData.asn1Curve || 'RSA';

      const items: ToolResultItem[] = [
        { label: 'Security Grade', value: `${audit.grade || 'N/A'} (Score: ${audit.score || 0}/100)`, status: audit.grade === 'A' || audit.grade === 'B' ? 'pass' : audit.grade === 'C' ? 'warn' : 'fail' },
        { label: 'Negotiated TLS Version', value: resData.protocol || 'Unknown', status: ratings.protocol === 'pass' ? 'pass' : 'fail' },
        { label: 'Negotiated Cipher Suite', value: resData.cipher?.name || 'Unknown', status: ratings.cipher === 'pass' ? 'pass' : 'fail' },
        { label: 'Validation Status', value: resData.isExpired ? 'EXPIRED' : 'VALID', status: resData.isExpired ? 'fail' : 'pass' },
        { label: 'Remaining Validity', value: `${resData.daysRemaining} days`, status: ratings.expiry === 'pass' ? 'pass' : ratings.expiry === 'warn' ? 'warn' : 'fail' },
        { label: 'Key Strength', value: `${resData.bits || 'unknown'} bits (${keyLabel})`, status: ratings.key === 'pass' ? 'pass' : 'fail' },
        { label: 'Signature Algorithm', value: resData.sigalg || 'Unknown', status: ratings.signature === 'pass' ? 'pass' : 'fail' },
        { label: 'CA Certificate', value: resData.ca ? 'Yes (Certificate Authority)' : 'No (End-entity)', status: 'info' },
        { label: 'Self-Signed', value: resData.isSelfSigned ? 'Yes (Untrusted)' : 'No (Trusted)', status: resData.isSelfSigned ? 'fail' : 'pass' },
      ];

      const findingsList = audit.findings || [];
      const structuredFindings: Finding[] = findingsList.map((f, idx) => ({
        id: `ssl-${f.rule.toLowerCase().replace(/[^a-z0-9]+/g, '-') || idx}`,
        title: f.rule,
        severity: f.scoreDeduction >= 30 ? 'critical' : f.scoreDeduction >= 20 ? 'high' : f.scoreDeduction >= 10 ? 'medium' : 'low',
        confidence: 'high',
        evidence: f.impact,
        remediation: 'Upgrade TLS protocol, cipher suites, or certificate chain to align with Mozilla Modern/Intermediate TLS guidelines.',
        source: 'ssl-checker',
        references: ['https://wiki.mozilla.org/Security/Server_Side_TLS'],
      }));

      const findingsStr = findingsList.length > 0
        ? findingsList.map((f) => `[DEDUCTION: -${f.scoreDeduction}pts] ${f.rule}: ${f.impact}`).join('\n')
        : 'No major security flaws or deprecated configurations identified. Configuration conforms to modern standards.';

      const raw = `======================================================================
         SSL/TLS DEEP CRYPTOGRAPHIC & COMPLIANCE REPORT
======================================================================
Target Hostname:      ${resData.hostname}
Security Rating:      Grade ${audit.grade} (Score: ${audit.score}/100)
Connection Status:    Negotiation Succeeded

[1] TLS CONNECTION METADATA
--------------------------------------------------
Negotiated Protocol:  ${resData.protocol || 'N/A'}
Negotiated Cipher:    ${resData.cipher?.name || 'N/A'}
Cipher SSL Version:   ${resData.cipher?.version || 'N/A'}
Standard RFC Name:    ${resData.cipher?.standardName || 'N/A'}

[2] PEER CERTIFICATE DETAILS
--------------------------------------------------
Subject Common Name:  ${resData.subject?.CN || 'N/A'}
Subject Organization: ${resData.subject?.O || 'N/A'}
Issuer Common Name:   ${resData.issuer?.CN || 'N/A'}
Issuer Organization:  ${resData.issuer?.O || 'N/A'}
Serial Number:        ${resData.serialNumber || 'N/A'}
SHA-256 Fingerprint:  ${resData.fingerprint256 || 'N/A'}
SHA-1 Fingerprint:    ${resData.fingerprint || 'N/A'}
Certificate Authority: ${resData.ca ? 'YES' : 'NO'}

[3] KEY & CRYPTOGRAPHIC PARAMETERS
--------------------------------------------------
Public Key Strength:  ${resData.bits || 'unknown'} bits
Asymmetric Type:      ${keyLabel}
Signature Algorithm:  ${resData.sigalg || 'N/A'}
EC Named Curve:       ${resData.nistCurve || resData.asn1Curve || 'None'}

[4] CERTIFICATE VALIDITY DATES
--------------------------------------------------
Valid From:           ${validFromDate.toISOString()}
Valid To:             ${validToDate.toISOString()}
Status:               ${resData.isExpired ? 'EXPIRED (Browser Blocked!)' : 'ACTIVE / VALID'}
Days Until Expiry:    ${resData.daysRemaining} days remaining

[5] SUBJECT ALTERNATIVE NAMES (SANs)
--------------------------------------------------
${resData.subjectaltname || 'None configured'}

[6] AUTHORITY INFORMATION ACCESS (AIA)
--------------------------------------------------
OCSP Responder URLs:  ${resData.ocspUrls?.join(', ') || 'None'}
CA Issuer URLs:       ${resData.caIssuers?.join(', ') || 'None'}

[7] CRYPTOGRAPHIC AUDIT FINDINGS
--------------------------------------------------
${findingsStr}

======================================================================
`;

      return {
        success: true,
        summary: `Grade ${audit.grade} (${audit.score}/100) — TLS Version: ${resData.protocol} — ${resData.isExpired ? 'EXPIRED' : 'VALID'}`,
        data: resData,
        rawOutput: raw,
        explanation: 'TLS/SSL Cryptographic Auditing evaluates secure negotiation properties (ciphers, handshake versions) and the public key parameters of the host\'s leaf certificate. Maintaining a modern TLS 1.3/1.2 layer with strong ECDHE AEAD ciphers, SHA-256 signatures, and >=2048-bit RSA or >=256-bit EC/Ed25519 keys prevents eavesdropping and downgrade attacks.',
        items,
        findings: structuredFindings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      return {
        success: false,
        summary: 'Failed to contact SSL Checker API',
        data: {},
        rawOutput: `Error: ${getErrorMessage(err)}`,
      };
    }
  },
};

export const corsCheckerTool: ToolDefinition = {
  id: 'cors-checker',
  slug: 'cors-checker',
  name: 'CORS Policy Checker',
  category: 'web-security',
  description: 'Evaluate Cross-Origin Resource Sharing configuration of a target URL. Probes reflected origins, null origin, wildcards, credentials support, and checks for potential hijacking flaws.',
  shortDescription: 'Audit CORS policy configurations',
  tags: ['cors', 'origin', 'credentials', 'api', 'vulnerability'],
  difficulty: 'intermediate',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    { id: 'url', label: 'Target URL', type: 'text', placeholder: 'e.g., https://api.github.com', required: true },
  ],
  execute: async (inputs, context) => {
    const url = asString(inputs.url, 'Target URL', 2048).trim();
    try {
      const response = await fetch('/api/cors', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<CorsApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `CORS audit failed (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const vulnerabilityLevel = resData.vulnerabilityLevel || 'info';
      const items: ToolResultItem[] = [
        {
          label: 'Security Assessment',
          value: vulnerabilityLevel.toUpperCase(),
          status:
            vulnerabilityLevel === 'critical' || vulnerabilityLevel === 'high'
              ? 'fail'
              : vulnerabilityLevel === 'medium'
                ? 'warn'
                : 'pass',
        },
      ];

      const structuredFindings: Finding[] = [];
      (resData.findings || []).forEach((finding, idx) => {
        const isIssue = vulnerabilityLevel !== 'info';
        items.push({
          label: `Finding ${idx + 1}`,
          value: finding,
          status:
            vulnerabilityLevel === 'critical' || vulnerabilityLevel === 'high'
              ? 'fail'
              : vulnerabilityLevel === 'medium' || vulnerabilityLevel === 'low'
                ? 'warn'
                : 'pass',
        });
        if (isIssue) {
          structuredFindings.push({
            id: `cors-finding-${idx + 1}`,
            title: `CORS policy issue (${vulnerabilityLevel.toUpperCase()})`,
            severity: vulnerabilityLevel,
            confidence: 'high',
            evidence: finding,
            remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and never combine reflected or null origins with Access-Control-Allow-Credentials: true.',
            source: 'cors-checker',
            references: ['https://portswigger.net/web-security/cors'],
          });
        }
      });

      const raw = `CORS Analysis for: ${resData.url}
Vulnerability Level: ${vulnerabilityLevel.toUpperCase()}

[Origin Test: Arbitrary Domain (https://evil.example.com)]
  Status: ${resData.maliciousOriginTest?.status || 'Error/Blocked'}
  Access-Control-Allow-Origin: ${resData.maliciousOriginTest?.allowOrigin || 'Not reflected (Safe)'}
  Access-Control-Allow-Credentials: ${resData.maliciousOriginTest?.allowCredentials ? 'true (Vulnerable!)' : 'false (Secure)'}
${resData.nullOriginTest ? `
[Origin Test: Null Origin (null)]
  Status: ${resData.nullOriginTest.status || 'Error/Blocked'}
  Access-Control-Allow-Origin: ${resData.nullOriginTest.allowOrigin || 'Not accepted (Safe)'}
  Access-Control-Allow-Credentials: ${resData.nullOriginTest.allowCredentials ? 'true (Vulnerable!)' : 'false (Secure)'}
` : ''}
[Origin Test: Wildcard (*)]
  Access-Control-Allow-Origin: ${resData.wildcardTest?.allowOrigin || 'Not supported'}
  Access-Control-Allow-Credentials: ${resData.wildcardTest?.allowCredentials ? 'true' : 'false'}

[Findings Summary]
${(resData.findings || []).map((f) => `- ${f}`).join('\n')}
`;

      return {
        success: true,
        summary: `CORS vulnerability level: ${vulnerabilityLevel.toUpperCase()}`,
        data: resData,
        rawOutput: raw,
        severity: vulnerabilityLevel,
        explanation: 'CORS (Cross-Origin Resource Sharing) controls which origins may read responses cross-origin. Reflecting arbitrary or null origins alongside Access-Control-Allow-Credentials: true allows hostile sites to read authenticated data.',
        items,
        findings: structuredFindings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      return {
        success: false,
        summary: 'Failed to contact CORS Checker API',
        data: {},
        rawOutput: `Error: ${getErrorMessage(err)}`,
      };
    }
  },
};

export const robotsTxtTool: ToolDefinition = {
  id: 'robots-txt-viewer',
  slug: 'robots-txt-viewer',
  name: 'robots.txt Viewer',
  category: 'web-security',
  description: 'Download and view the robots.txt file of any website to reveal hidden administration directories, crawl rules, sitemaps, and bot instructions.',
  shortDescription: 'Fetch and view robots.txt crawl rules',
  tags: ['robots', 'crawl', 'admin', 'sitemap', 'recon'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    { id: 'url', label: 'Website URL', type: 'text', placeholder: 'e.g., google.com', required: true },
  ],
  execute: async (inputs, context) => {
    const url = asString(inputs.url, 'Website URL', 2048).trim();
    try {
      const response = await fetch('/api/robots', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<RobotsApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `Failed to fetch robots.txt (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const items: ToolResultItem[] = [
        { label: 'Status', value: resData.found ? 'FOUND' : 'NOT FOUND', status: resData.found ? 'pass' : 'warn' },
      ];

      return {
        success: true,
        summary: resData.found ? 'robots.txt found successfully' : 'robots.txt not found',
        data: resData,
        rawOutput: resData.content || 'robots.txt not found',
        explanation: 'robots.txt tells search engine crawlers which URLs they can request from your site. In a security context, it is checked during reconnaissance to identify administration portals or sensitive paths that should rely on authentication rather than obscurity.',
        items,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      return {
        success: false,
        summary: 'Failed to query robots.txt API',
        data: {},
        rawOutput: `Error: ${getErrorMessage(err)}`,
      };
    }
  },
};

export const securityTxtTool: ToolDefinition = {
  id: 'security-txt-checker',
  slug: 'security-txt-checker',
  name: 'security.txt Checker',
  category: 'web-security',
  description: 'Probe a domain for the presence of a security.txt file (RFC 9116) at standard paths. Parses security contact info, encryption keys, and policy guidelines.',
  shortDescription: 'Fetch and parse security.txt contact info',
  tags: ['security.txt', 'rfc9116', 'contact', 'vulnerability', 'disclosure'],
  difficulty: 'beginner',
  executionType: 'server',
  isFeatured: false,
  inputs: [
    { id: 'url', label: 'Domain or URL', type: 'text', placeholder: 'e.g., google.com', required: true },
  ],
  execute: async (inputs, context) => {
    const url = asString(inputs.url, 'Domain or URL', 2048).trim();
    try {
      const response = await fetch('/api/security-txt', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
        signal: context?.signal,
      });

      const resData = await parseJsonSafe<SecurityTxtApiResponse>(response);
      if (!response.ok || !resData?.success) {
        const message = resData?.message || resData?.error || `Failed to check security.txt (HTTP ${response.status})`;
        return {
          success: false,
          summary: message,
          data: {},
          rawOutput: `Error: ${message}`,
        };
      }

      const items: ToolResultItem[] = [
        { label: 'Status', value: resData.found ? 'FOUND' : 'NOT FOUND', status: resData.found ? 'pass' : 'warn' },
      ];
      const findings: Finding[] = [];

      if (resData.found) {
        items.push({ label: 'Discovered Path', value: resData.path || 'N/A', status: 'info' });
        if (resData.expired) {
          items.push({ label: 'Expiry Status', value: 'EXPIRED (RFC 9116)', status: 'warn' });
          findings.push({
            id: 'security-txt-expired',
            title: 'security.txt Expires timestamp is in the past',
            severity: 'low',
            confidence: 'high',
            evidence: `${resData.path} has an expired Expires directive.`,
            remediation: 'Refresh the Expires timestamp in /.well-known/security.txt (recommended within 1 year) per RFC 9116.',
            source: 'security-txt-checker',
            references: ['https://datatracker.ietf.org/doc/html/rfc9116'],
          });
        }
        const contacts = resData.directives?.contact || [];
        contacts.forEach((c) => {
          items.push({ label: 'Contact Method', value: c, status: 'info' });
        });
      } else {
        findings.push({
          id: 'security-txt-missing',
          title: 'Missing RFC 9116 security.txt disclosure file',
          severity: 'info',
          confidence: 'high',
          evidence: `No security.txt was found at /.well-known/security.txt or /security.txt for ${url}.`,
          remediation: 'Publish /.well-known/security.txt with Contact and Expires directives so researchers know how to report vulnerabilities.',
          source: 'security-txt-checker',
          references: ['https://datatracker.ietf.org/doc/html/rfc9116'],
        });
      }

      return {
        success: true,
        summary: resData.found ? `security.txt found at ${resData.path}${resData.expired ? ' (expired)' : ''}` : 'security.txt not found',
        data: resData,
        rawOutput: resData.found ? resData.content : resData.message || 'security.txt not found',
        explanation: 'security.txt is an RFC 9116 standard defining a text file that websites use to outline their security contact information, encryption keys, and vulnerability disclosure policies.',
        items,
        findings,
      };
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') throw err;
      return {
        success: false,
        summary: 'Failed to query security.txt API',
        data: {},
        rawOutput: `Error: ${getErrorMessage(err)}`,
      };
    }
  },
};

export const webSecurityTools: ToolDefinition[] = [
  urlAnalyzerTool,
  cspGeneratorTool,
  httpHeaderCheckerTool,
  sslCheckerTool,
  corsCheckerTool,
  robotsTxtTool,
  securityTxtTool,
];
