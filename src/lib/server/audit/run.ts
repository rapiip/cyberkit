import type { Finding } from '@/lib/tools/types';
import { normalizeTargetUrl, PublicTargetError, resolveAndBlockPrivateIp } from '@/lib/server/scanner';
import { isWeakSignatureAlgorithm } from '@/lib/server/tls-parse';
import { analyzeHtmlDocument } from './html';
import {
  cookieFlags,
  cspWeaknesses,
  hasEffectiveClickjackingProtection,
  hasValidNosniff,
  hstsQuality,
  redactSetCookie,
} from './headers';
import {
  compareWithBaseline,
  diffSnapshot,
  sanitizeBaseline,
  type AuditFinding,
  type SnapshotInput,
} from './baseline';
import {
  checkCorsPolicy,
  checkDns,
  checkStandardsFiles,
  checkSupportFiles,
  checkTls,
  fetchWebSnapshot,
  summarizeStandardsFiles,
} from './probes';

type CheckStatus = 'pass' | 'warn' | 'fail' | 'error';
type Severity = Finding['severity'];
type Confidence = Finding['confidence'];

export interface AuditCheck {
  name: string;
  status: CheckStatus;
  message: string;
  details: string;
}

export const SCORE_WEIGHTS = {
  https: 10,
  tls: 12,
  hsts: 8,
  csp: 10,
  clickjacking: 6,
  nosniff: 6,
  referrerPolicy: 4,
  permissionsPolicy: 4,
  crossOriginIsolation: 8,
  cors: 8,
  cookies: 8,
  securityTxt: 6,
  robots: 4,
  mixedContent: 6,
  serverDisclosure: 2,
  cacheControl: 3,
} as const;

function scoreToGrade(score: number) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

function makeFinding(
  id: string,
  title: string,
  severity: Severity,
  confidence: Confidence,
  evidence: string,
  remediation: string,
  source: string,
  references: string[],
  weight: number
): AuditFinding {
  return { id, title, severity, confidence, evidence, remediation, source, references, weight };
}

export interface RunWebsiteAuditInput {
  url: string;
  baseline?: unknown;
  scanDepth?: 'standard' | 'deep' | string;
}

/**
 * Single in-process Website Security Audit engine.
 *
 * Used directly by both `POST /api/audit` and `POST /api/watchlist/run`,
 * eliminating HTTP loopback self-fetches and Host-header origin SSRF.
 */
export async function runWebsiteAudit(input: RunWebsiteAuditInput) {
  if (typeof input.url !== 'string' || !input.url.trim()) {
    throw new PublicTargetError('Invalid URL provided', 400, 'INVALID_URL');
  }

  const targetUrl = normalizeTargetUrl(input.url);
  const hostname = targetUrl.hostname.replace(/^\[|\]$/g, '');
  await resolveAndBlockPrivateIp(hostname);

  const initialIsHttps = targetUrl.protocol === 'https:';
  const baseline = sanitizeBaseline(input.baseline);
  const deep = input.scanDepth === 'deep';

  const [dnsResult, initialTlsResult, webResult, fileResults, corsProbes, standardsResults] = await Promise.all([
    checkDns(hostname, deep),
    checkTls(hostname, initialIsHttps, Number(targetUrl.port || 443)),
    fetchWebSnapshot(targetUrl),
    checkSupportFiles(targetUrl, deep),
    deep ? checkCorsPolicy(targetUrl) : Promise.resolve([]),
    deep ? checkStandardsFiles(targetUrl) : Promise.resolve([]),
  ]);

  let finalUrlObj = targetUrl;
  if (webResult.success) {
    try {
      finalUrlObj = new URL(webResult.finalUrl);
    } catch {
      finalUrlObj = targetUrl;
    }
  }

  const finalIsHttps = finalUrlObj.protocol === 'https:';
  const downgradedToHttp = initialIsHttps && webResult.success && !finalIsHttps;
  const upgradedToHttps = !initialIsHttps && webResult.success && finalIsHttps;

  // If an HTTP URL redirected to HTTPS, probe TLS on the final HTTPS endpoint
  // rather than falsely reporting missing HTTPS or skipping TLS checks.
  const tlsResult = upgradedToHttps
    ? await checkTls(finalUrlObj.hostname.replace(/^\[|\]$/g, ''), true, Number(finalUrlObj.port || 443))
    : initialTlsResult;

  const isHttps = finalIsHttps;
  const findings: AuditFinding[] = [];
  const headers = webResult.headers || {};
  const checks: AuditCheck[] = [];
  const htmlAnalysis =
    webResult.success && webResult.body ? analyzeHtmlDocument(webResult.body, webResult.finalUrl) : null;

  if (deep && dnsResult.posture) {
    const { spf, dmarc, mx, caa, lookups } = dnsResult.posture;
    if (spf.length === 0 && lookups.txt !== 'failed') {
      findings.push(
        makeFinding(
          'spf-missing',
          'SPF record is missing',
          'medium',
          'high',
          `The TXT query for ${hostname} returned no SPF record.`,
          'Publish one SPF policy and terminate it with -all or an intentionally documented ~all.',
          `DNS TXT ${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc7208'],
          0
        )
      );
    } else if (spf.length > 1) {
      findings.push(
        makeFinding(
          'spf-multiple',
          'Multiple SPF records were found',
          'high',
          'high',
          `${spf.length} SPF TXT records were returned.`,
          'Merge SPF mechanisms into one record; multiple SPF records cause PermError.',
          `DNS TXT ${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc7208'],
          0
        )
      );
    } else if (spf.length === 1 && /\+all\b/i.test(spf[0])) {
      findings.push(
        makeFinding(
          'spf-plus-all',
          'SPF authorizes every sender',
          'critical',
          'high',
          `SPF: ${spf[0]}`,
          'Replace +all with a restrictive terminal mechanism such as -all.',
          `DNS TXT ${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc7208'],
          0
        )
      );
    }
    if (!dmarc && lookups.dmarc !== 'failed') {
      findings.push(
        makeFinding(
          'dmarc-missing',
          'DMARC policy is missing',
          'medium',
          'high',
          `The TXT query for _dmarc.${hostname} returned no DMARC record.`,
          'Publish a DMARC record, start with p=none and reporting, then progressively enforce quarantine/reject.',
          `DNS TXT _dmarc.${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc7489'],
          0
        )
      );
    } else if (dmarc && /\bp=none\b/i.test(dmarc)) {
      findings.push(
        makeFinding(
          'dmarc-monitor-only',
          'DMARC is monitor-only',
          'low',
          'high',
          `DMARC: ${dmarc}`,
          'Move toward p=quarantine or p=reject after reviewing aggregate reports.',
          `DNS TXT _dmarc.${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc7489'],
          0
        )
      );
    }
    if (lookups.mx === 'found' && mx.length > 0 && caa.length === 0 && lookups.caa !== 'failed') {
      findings.push(
        makeFinding(
          'caa-missing',
          'CAA records are missing for a mail-enabled domain',
          'low',
          'medium',
          `MX hosts: ${mx.slice(0, 3).join(', ')}. The CAA query returned no record.`,
          'Consider publishing CAA issuer constraints to reduce unauthorized certificate issuance.',
          `DNS CAA ${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc8659'],
          0
        )
      );
    }
    if (dnsResult.posture.incomplete) {
      const failedLookups = Object.entries(lookups)
        .filter(([, state]) => state === 'failed')
        .map(([key]) => key);
      findings.push(
        makeFinding(
          'dns-posture-incomplete',
          'DNS mail posture checks did not complete',
          'info',
          'high',
          `These lookups did not return an answer: ${failedLookups.join(', ')}. No missing-record finding is derived from a failed query.`,
          'Re-run the audit when the resolver is reachable; record absence is only reported after an authoritative empty answer.',
          `DNS ${hostname}`,
          ['https://www.rfc-editor.org/rfc/rfc1034'],
          0
        )
      );
    }
  }

  if (!dnsResult.success) {
    findings.push(
      dnsResult.lookupFailed
        ? makeFinding(
            'dns-lookup-incomplete',
            'DNS address lookup did not complete',
            'info',
            'high',
            `A/AAAA lookups did not complete: ${dnsResult.errors[0] || 'resolver did not answer'}. No claim is made about A/AAAA publication in this run.`,
            'Re-run the audit when the resolver is reachable; a failed lookup is not evidence that the hostname is unpublished.',
            'DNS resolution',
            ['https://www.rfc-editor.org/rfc/rfc1034'],
            0
          )
        : makeFinding(
            'dns-resolution-failed',
            'Hostname did not resolve publicly',
            'critical',
            'high',
            `The A and AAAA queries for ${hostname} answered with no records.`,
            'Verify the hostname, DNS publication, and availability before re-running the audit.',
            'DNS resolution',
            ['https://www.rfc-editor.org/rfc/rfc1034'],
            0
          )
    );
  }

  if (downgradedToHttp) {
    findings.push(
      makeFinding(
        'https-downgrade',
        'HTTPS request redirected down to plaintext HTTP',
        'critical',
        'high',
        `Requested ${targetUrl.toString()} but the redirect chain ended at ${webResult.finalUrl}.`,
        'Ensure all redirects preserve HTTPS and never downgrade visitors to plaintext HTTP.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
        SCORE_WEIGHTS.https
      )
    );
  } else if (!isHttps) {
    findings.push(
      makeFinding(
        'https-missing',
        'HTTPS is not enforced',
        'critical',
        'high',
        `The final URL uses ${finalUrlObj.protocol}.`,
        'Redirect all browser traffic to HTTPS and preload HSTS once the HTTPS configuration is stable.',
        finalUrlObj.toString(),
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
        SCORE_WEIGHTS.https
      )
    );
  }

  if (isHttps && !tlsResult.success) {
    findings.push(
      makeFinding(
        'tls-invalid',
        'TLS handshake or certificate validation failed',
        'high',
        'high',
        tlsResult.error || tlsResult.authorizationError || 'TLS session was not authorized.',
        'Serve a valid certificate chain, modern TLS configuration, and strong ciphers.',
        hostname,
        ['https://owasp.org/www-project-web-security-testing-guide/'],
        SCORE_WEIGHTS.tls
      )
    );
  }

  if (tlsResult.validTo) {
    const expiresAt = new Date(tlsResult.validTo).getTime();
    const daysRemaining = Math.ceil((expiresAt - Date.now()) / 86_400_000);
    if (Number.isFinite(daysRemaining) && daysRemaining <= 30) {
      findings.push(
        makeFinding(
          daysRemaining < 0 ? 'certificate-expired' : 'certificate-expiring-soon',
          daysRemaining < 0 ? 'TLS certificate has expired' : 'TLS certificate expires within 30 days',
          daysRemaining < 0 ? 'critical' : daysRemaining <= 7 ? 'high' : 'medium',
          'high',
          daysRemaining < 0
            ? `Certificate expired ${Math.abs(daysRemaining)} day(s) ago.`
            : `Certificate expires in ${daysRemaining} day(s) on ${tlsResult.validTo}.`,
          'Renew and deploy the certificate before expiration, then verify the complete trust chain.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          0
        )
      );
    }
  }

  // Evaluate deep TLS certificate details whenever a certificate was observed,
  // even if chain/hostname trust validation failed (`authorized === false`).
  if (deep && tlsResult.details) {
    const tlsDetails = tlsResult.details;
    if (tlsDetails.hostnameCovered === false) {
      findings.push(
        makeFinding(
          'tls-hostname-mismatch',
          'Certificate does not cover the requested hostname',
          'critical',
          'high',
          `tls.checkServerIdentity rejected ${hostname}: ${tlsDetails.hostnameError || 'no matching SAN or CN'}. SAN entries: ${tlsDetails.subjectAltNames.join(', ') || 'none'}.`,
          'Issue or install a certificate whose SAN set covers the exact hostname, then verify chain trust after deployment.',
          hostname,
          ['https://www.rfc-editor.org/rfc/rfc6125'],
          tlsResult.success ? Math.round(SCORE_WEIGHTS.tls / 2) : 0
        )
      );
    }
    if (tlsDetails.isSelfSigned) {
      findings.push(
        makeFinding(
          'tls-self-signed',
          'Certificate chain is self-signed',
          'high',
          'high',
          `Issuer and subject are identical: ${tlsResult.issuer}.`,
          'Replace the self-signed certificate with one issued by a publicly trusted CA.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          0
        )
      );
    }
    if (tlsDetails.weakKey) {
      findings.push(
        makeFinding(
          'tls-weak-key',
          'Certificate uses a weak key length',
          'high',
          'high',
          `${tlsDetails.keyType === 'unknown' ? 'Public key' : `${tlsDetails.keyType.toUpperCase()} key`} size: ${tlsDetails.bits} bits, below the ${tlsDetails.minimumKeyBits}-bit minimum for this algorithm.`,
          tlsDetails.keyType === 'ec'
            ? 'Reissue the certificate on P-256 or a stronger curve.'
            : 'Reissue the certificate with an RSA key of at least 2048 bits, or migrate to ECDSA P-256 or stronger.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          0
        )
      );
    }
    if (!tlsDetails.weakKey && tlsDetails.bits !== null && tlsDetails.minimumKeyBits === null) {
      findings.push(
        makeFinding(
          'tls-key-strength-unverified',
          'Certificate key strength could not be evaluated',
          'info',
          'low',
          `Key length ${tlsDetails.bits} bits was reported, but the public key algorithm could not be identified from the certificate.`,
          'Confirm the key algorithm out of band; key length alone is not a measure of strength for every algorithm.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          0
        )
      );
    }
    if (tlsDetails.weakCipher) {
      findings.push(
        makeFinding(
          'tls-weak-cipher',
          'Negotiated cipher suite is considered weak',
          'high',
          'high',
          `Cipher: ${tlsResult.cipher?.name || tlsResult.cipher?.standardName || 'unknown'}.`,
          'Remove RC4, 3DES, DES, NULL, EXPORT, and MD5-based suites from the server cipher list.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          0
        )
      );
    }
    if (isWeakSignatureAlgorithm(tlsDetails.signatureAlgorithm)) {
      findings.push(
        makeFinding(
          'tls-weak-signature',
          'Certificate is signed with a deprecated digest algorithm',
          'medium',
          'high',
          `Signature algorithm: ${tlsDetails.signatureAlgorithm}.`,
          'Reissue the certificate with a SHA-256 or stronger signature algorithm.',
          hostname,
          ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
          0
        )
      );
    }
    if (tlsDetails.ocspStatus === 'not-stapled') {
      findings.push(
        makeFinding(
          'tls-ocsp-not-stapled',
          'Handshake did not carry a stapled OCSP response',
          'info',
          'medium',
          `A status request was sent during the handshake and no OCSPResponse was observed. Certificate responder URL(s): ${tlsDetails.ocspUrls.join(', ') || 'none'}.`,
          'Enable OCSP stapling so clients avoid a separate responder request. An OCSP URL inside the certificate is not evidence of stapling.',
          hostname,
          ['https://www.rfc-editor.org/rfc/rfc6961'],
          0
        )
      );
    }
  }

  if (tlsResult.handshakeCompleted && tlsResult.protocol && !/^TLSv1\.[23]$/.test(tlsResult.protocol)) {
    findings.push(
      makeFinding(
        'tls-legacy-protocol',
        'Legacy TLS protocol detected',
        'medium',
        'medium',
        `Negotiated protocol: ${tlsResult.protocol}.`,
        'Disable legacy TLS versions and prefer TLS 1.3 or TLS 1.2 with modern cipher suites.',
        hostname,
        ['https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'],
        tlsResult.success ? Math.round(SCORE_WEIGHTS.tls / 2) : 0
      )
    );
  }

  if (!webResult.success) {
    findings.push(
      makeFinding(
        'http-fetch-failed',
        'HTTP response could not be retrieved',
        'medium',
        'high',
        webResult.error || 'The audit could not fetch the target URL.',
        'Confirm the target answers unauthenticated requests from a datacenter network. Header and cookie controls cannot be graded when no response is retrievable.',
        targetUrl.toString(),
        ['https://developer.mozilla.org/docs/Web/HTTP/Status'],
        Math.round(SCORE_WEIGHTS.csp / 2)
      )
    );
  }

  if (webResult.success && !headers['content-security-policy']) {
    findings.push(
      makeFinding(
        'csp-missing',
        'Content-Security-Policy header is missing',
        'high',
        'high',
        'No Content-Security-Policy header was returned in the main response.',
        'Deploy a restrictive CSP that removes inline script execution and narrows allowed origins.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/CSP'],
        SCORE_WEIGHTS.csp
      )
    );
  }

  const cspPolicy = headers['content-security-policy'] || '';
  if (deep && webResult.success && cspPolicy) {
    for (const weakness of cspWeaknesses(cspPolicy)) {
      findings.push(
        makeFinding(
          weakness.id,
          'Content Security Policy is present but weak',
          weakness.severity,
          weakness.confidence,
          weakness.message,
          "Harden CSP with restrictive default-src/script-src, object-src 'none', base-uri, and frame-ancestors directives. Prefer nonces or hashes over unsafe-inline.",
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/CSP'],
          0
        )
      );
    }
  }

  if (isHttps && webResult.success && !headers['strict-transport-security']) {
    findings.push(
      makeFinding(
        'hsts-missing',
        'Strict-Transport-Security header is missing',
        'medium',
        'high',
        'No HSTS header was returned on the HTTPS response.',
        'Send Strict-Transport-Security with an appropriate max-age and includeSubDomains when safe.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
        SCORE_WEIGHTS.hsts
      )
    );
  }

  if (deep && isHttps && webResult.success && headers['strict-transport-security']) {
    const quality = hstsQuality(headers['strict-transport-security']);
    if (quality.zeroMaxAge || quality.shortMaxAge) {
      findings.push(
        makeFinding(
          quality.zeroMaxAge ? 'hsts-disabled' : 'hsts-short-max-age',
          quality.zeroMaxAge ? 'HSTS is explicitly disabled' : 'HSTS max-age is shorter than six months',
          quality.zeroMaxAge ? 'high' : 'low',
          'high',
          `Strict-Transport-Security: ${headers['strict-transport-security']}.`,
          'Use a durable max-age after validating HTTPS coverage. Add includeSubDomains and preload only when operationally safe.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security'],
          0
        )
      );
    }
  }

  const clickjackingProtected = hasEffectiveClickjackingProtection(headers);
  if (webResult.success && !clickjackingProtected) {
    findings.push(
      makeFinding(
        'clickjacking-protection-missing',
        'Clickjacking protection is missing or ineffective',
        'medium',
        'high',
        'Neither a valid X-Frame-Options (DENY/SAMEORIGIN) nor a restrictive CSP frame-ancestors directive was present.',
        'Set X-Frame-Options: DENY/SAMEORIGIN and frame-ancestors in CSP to restrict framing.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Frame-Options'],
        SCORE_WEIGHTS.clickjacking
      )
    );
  }

  const nosniffValid = hasValidNosniff(headers);
  if (webResult.success && !nosniffValid) {
    findings.push(
      makeFinding(
        'nosniff-missing',
        'X-Content-Type-Options: nosniff is missing',
        'medium',
        'high',
        headers['x-content-type-options']
          ? `X-Content-Type-Options was set to an invalid value: ${headers['x-content-type-options']}.`
          : 'The response did not include X-Content-Type-Options: nosniff.',
        'Send X-Content-Type-Options: nosniff for script, style, and document responses.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options'],
        SCORE_WEIGHTS.nosniff
      )
    );
  }

  const referrerPolicy = (headers['referrer-policy'] || '').trim().toLowerCase();
  const leakyReferrerPolicies = new Set(['unsafe-url', 'no-referrer-when-downgrade', 'origin-when-cross-origin']);
  if (webResult.success && !referrerPolicy) {
    findings.push(
      makeFinding(
        'referrer-policy-missing',
        'Referrer-Policy header is missing',
        'low',
        'high',
        'The response did not set Referrer-Policy, so the browser default decides how much URL data leaks to third parties.',
        'Send Referrer-Policy: strict-origin-when-cross-origin or no-referrer for sensitive paths.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy'],
        SCORE_WEIGHTS.referrerPolicy
      )
    );
  } else if (referrerPolicy && referrerPolicy.split(',').every((token) => leakyReferrerPolicies.has(token.trim()))) {
    findings.push(
      makeFinding(
        'referrer-policy-weak',
        'Referrer-Policy leaks referrer data across origins',
        'low',
        'high',
        `Referrer-Policy=${headers['referrer-policy']}.`,
        'Prefer strict-origin-when-cross-origin or no-referrer so full URLs are not sent to other origins.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Referrer-Policy'],
        SCORE_WEIGHTS.referrerPolicy
      )
    );
  }

  if (webResult.success && !headers['permissions-policy']) {
    findings.push(
      makeFinding(
        'permissions-policy-missing',
        'Permissions-Policy header is missing',
        'low',
        'medium',
        'The response did not define any browser feature policy restrictions.',
        'Define Permissions-Policy to disable unneeded browser features such as camera, microphone, and geolocation.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Permissions-Policy'],
        SCORE_WEIGHTS.permissionsPolicy
      )
    );
  }

  const coop = headers['cross-origin-opener-policy'];
  const coep = headers['cross-origin-embedder-policy'];
  const corp = headers['cross-origin-resource-policy'];
  if (webResult.success && (!coop || !coep || !corp)) {
    findings.push(
      makeFinding(
        'cross-origin-isolation-incomplete',
        'Cross-origin isolation headers are incomplete',
        'low',
        'medium',
        `COOP=${coop || 'missing'}, COEP=${coep || 'missing'}, CORP=${corp || 'missing'}.`,
        'Set COOP, COEP, and CORP deliberately if the site depends on cross-origin isolation or wants stricter embedding/resource controls.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy'],
        SCORE_WEIGHTS.crossOriginIsolation
      )
    );
  }

  const corsOrigin = headers['access-control-allow-origin'];
  const corsCreds = headers['access-control-allow-credentials'];
  const wildcardWithCredentials = corsOrigin === '*' && corsCreds === 'true';
  if (webResult.success && wildcardWithCredentials) {
    findings.push(
      makeFinding(
        'cors-wildcard-credentials',
        'Wildcard CORS origin is combined with credentialed responses',
        'low',
        'high',
        `Access-Control-Allow-Origin=* with Access-Control-Allow-Credentials=true. Browsers reject credentialled reads when the origin is '*', so this combination is not directly exploitable, but it is one allow-list change away from exposing authenticated data.`,
        'Drop Access-Control-Allow-Credentials or return an explicit allow-list of trusted origins; "*" cannot act as an authenticated allow-list.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/CORS'],
        Math.round(SCORE_WEIGHTS.cors / 4)
      )
    );
  }

  const reflectedCors = corsProbes.find((probe) => probe.allowOrigin === probe.origin);
  if (deep && reflectedCors) {
    findings.push(
      makeFinding(
        reflectedCors.allowCredentials ? 'cors-reflection-credentials' : 'cors-origin-reflection',
        reflectedCors.allowCredentials
          ? 'CORS reflects an untrusted origin with credentials enabled'
          : 'CORS reflects an untrusted origin',
        reflectedCors.allowCredentials ? 'critical' : 'high',
        'high',
        `Origin ${reflectedCors.origin} received Access-Control-Allow-Origin=${reflectedCors.allowOrigin}; credentials=${reflectedCors.allowCredentials}.`,
        'Allow only explicit trusted origins, reject null/untrusted origins, and never combine arbitrary origins with credentials.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/CORS'],
        SCORE_WEIGHTS.cors
      )
    );
  }

  const redactedCookies = (webResult.setCookies || []).map((cookie) => ({
    raw: redactSetCookie(cookie),
    ...cookieFlags(cookie),
  }));
  const insecureCookies = redactedCookies.filter((cookie) => !cookie.secure || !cookie.httpOnly || !cookie.sameSite);
  if (webResult.success && insecureCookies.length > 0) {
    findings.push(
      makeFinding(
        'cookie-flags-missing',
        'One or more cookies are missing Secure, HttpOnly, or SameSite',
        'medium',
        'high',
        insecureCookies
          .slice(0, 3)
          .map((cookie) => cookie.raw)
          .join(' | '),
        'Mark session cookies as Secure and HttpOnly, and set an intentional SameSite value.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie'],
        SCORE_WEIGHTS.cookies
      )
    );
  }

  const securityText = fileResults.security;
  if (securityText.status === 200) {
    const expiresMatch = /^Expires:\s*(.+)$/mi.exec(securityText.text);
    if (!/^Contact:/mi.test(securityText.text) || !expiresMatch) {
      findings.push(
        makeFinding(
          'securitytxt-invalid',
          'security.txt is present but incomplete',
          'low',
          'medium',
          'security.txt did not include both Contact and Expires directives.',
          'Publish a valid RFC 9116 security.txt with at least Contact and Expires directives.',
          `${targetUrl.origin}/.well-known/security.txt`,
          ['https://www.rfc-editor.org/rfc/rfc9116'],
          SCORE_WEIGHTS.securityTxt
        )
      );
    } else {
      const expiresAt = Date.parse(expiresMatch[1].trim());
      if (!Number.isNaN(expiresAt) && expiresAt < Date.now()) {
        findings.push(
          makeFinding(
            'securitytxt-expired',
            'security.txt Expires timestamp is in the past',
            'low',
            'high',
            `security.txt expired on ${expiresMatch[1].trim()}.`,
            'Update the Expires directive in security.txt to a valid future RFC 3339 date.',
            `${targetUrl.origin}/.well-known/security.txt`,
            ['https://www.rfc-editor.org/rfc/rfc9116'],
            0
          )
        );
      }
    }
  } else {
    findings.push(
      makeFinding(
        'securitytxt-missing',
        'security.txt is missing',
        'low',
        'medium',
        `/.well-known/security.txt answered HTTP ${securityText.status || 'error'}, so no public disclosure policy could be read.`,
        'Publish a security.txt file for vulnerability disclosure contacts and expectations.',
        `${targetUrl.origin}/.well-known/security.txt`,
        ['https://www.rfc-editor.org/rfc/rfc9116'],
        SCORE_WEIGHTS.securityTxt
      )
    );
  }

  const robotsText = fileResults.robots;
  if (robotsText.status === 200) {
    if (/disallow:\s*\/(?:admin|backup|private|internal)/i.test(robotsText.text)) {
      findings.push(
        makeFinding(
          'robots-sensitive-paths',
          'robots.txt exposes sensitive path hints',
          'low',
          'medium',
          'robots.txt disallows paths that look administrative or private.',
          'Do not rely on robots.txt to hide sensitive paths. Protect or remove unnecessary disclosures.',
          `${targetUrl.origin}/robots.txt`,
          ['https://www.rfc-editor.org/rfc/rfc9309'],
          SCORE_WEIGHTS.robots
        )
      );
    }
  }

  if (isHttps && htmlAnalysis && htmlAnalysis.insecureReferences.length > 0) {
    findings.push(
      makeFinding(
        'mixed-content-signal',
        'Mixed-content references were detected in the HTML response',
        'medium',
        'medium',
        `${htmlAnalysis.insecureReferences.length} resource reference(s) resolved to http://, for example ${htmlAnalysis.insecureReferences.slice(0, 3).join(', ')}.`,
        'Remove insecure asset references or upgrade them to HTTPS to avoid mixed-content exposure.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
        SCORE_WEIGHTS.mixedContent
      )
    );
  }

  if (webResult.success && (headers.server || headers['x-powered-by'])) {
    findings.push(
      makeFinding(
        'server-disclosure',
        'Server technology is disclosed in response headers',
        'low',
        'high',
        [
          headers.server ? `Server: ${headers.server}` : '',
          headers['x-powered-by'] ? `X-Powered-By: ${headers['x-powered-by']}` : '',
        ]
          .filter(Boolean)
          .join('; ') + '.',
        'Remove or minimize server and framework version disclosure where practical to reduce passive fingerprinting.',
        webResult.finalUrl,
        [
          'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server',
        ],
        SCORE_WEIGHTS.serverDisclosure
      )
    );
  }

  const cacheControl = (headers['cache-control'] || '').toLowerCase();
  if (
    webResult.success &&
    /private|no-store/.test(cacheControl) === false &&
    /login|account|session|dashboard/i.test(webResult.finalUrl)
  ) {
    findings.push(
      makeFinding(
        'sensitive-cache-policy',
        'Sensitive-looking page lacks an explicit private/no-store cache policy',
        'medium',
        'low',
        `Cache-Control: ${headers['cache-control'] || 'missing'} for ${webResult.finalUrl}.`,
        'Set an explicit cache policy for authenticated or user-specific responses, usually private or no-store.',
        webResult.finalUrl,
        ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Cache-Control'],
        SCORE_WEIGHTS.cacheControl
      )
    );
  }

  const resourceInventory = {
    origins: [] as string[],
    iframes: [] as string[],
    scripts: [] as string[],
    stylesheets: [] as string[],
    images: [] as string[],
    forms: [] as string[],
    sri: { covered: 0, eligible: 0 },
  };
  if (deep && htmlAnalysis) {
    const externalOrigins = new Set(htmlAnalysis.origins);
    const iframeOrigins = htmlAnalysis.iframeOrigins;
    const thirdPartyScripts = htmlAnalysis.scripts;
    const inlineScripts = htmlAnalysis.inlineScripts;
    const insecureResources = htmlAnalysis.insecureReferences;
    const formsOverHttp = htmlAnalysis.insecureForms;
    const sourceMaps = htmlAnalysis.sourceMaps;
    if (externalOrigins.size > 0) {
      findings.push(
        makeFinding(
          'external-origin-inventory',
          'The page references external resource origins',
          'info',
          'high',
          `${externalOrigins.size} external origin(s): ${[...externalOrigins].slice(0, 12).join(', ')}.`,
          'Review every external origin, remove unnecessary dependencies, and constrain the final set with CSP.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy'],
          0
        )
      );
    }
    if (iframeOrigins.length > 0) {
      findings.push(
        makeFinding(
          'external-iframe',
          'External iframe content is embedded',
          'low',
          'high',
          `External iframe origin(s): ${iframeOrigins.slice(0, 8).join(', ')}.`,
          'Review embedded content permissions and restrict frame-src/frame-ancestors deliberately.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTML/Element/iframe'],
          0
        )
      );
    }
    resourceInventory.origins = [...externalOrigins].slice(0, 40);
    resourceInventory.iframes = iframeOrigins.slice(0, 20);

    if (thirdPartyScripts.length > 0) {
      findings.push(
        makeFinding(
          'third-party-scripts',
          'Third-party scripts are loaded by the page',
          'low',
          'high',
          `${thirdPartyScripts.length} external script(s): ${thirdPartyScripts.slice(0, 5).join(', ')}.`,
          'Inventory and minimize third-party JavaScript. Use CSP and Subresource Integrity where compatible.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity'],
          0
        )
      );
    }
    if (inlineScripts > 0 && !headers['content-security-policy']?.includes("'unsafe-inline'")) {
      findings.push(
        makeFinding(
          'inline-script-signal',
          'Inline script blocks were detected',
          'low',
          'medium',
          `${inlineScripts} script block(s) were present in the retrieved HTML.`,
          'Prefer nonce/hash-based CSP controls and avoid unrestricted inline script execution.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/HTTP/Headers/Content-Security-Policy/script-src'],
          0
        )
      );
    }
    if (formsOverHttp.length > 0) {
      findings.push(
        makeFinding(
          'insecure-form-action',
          'A form submits data to an HTTP endpoint',
          'high',
          'high',
          `HTTP form action(s): ${formsOverHttp.slice(0, 3).join(', ')}.`,
          'Submit forms only to HTTPS endpoints on an explicitly trusted origin.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
          0
        )
      );
    }
    if (insecureResources.length > 0 && !findings.some((finding) => finding.id === 'mixed-content-signal')) {
      findings.push(
        makeFinding(
          'insecure-resource-signal',
          'Insecure HTTP resources were detected in the page',
          'medium',
          'high',
          `${insecureResources.length} HTTP resource reference(s): ${insecureResources.slice(0, 5).join(', ')}.`,
          'Upgrade resource URLs to HTTPS and ensure redirects do not silently downgrade content.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Mixed_content'],
          0
        )
      );
    }
    const unverifiedTags = Math.max(0, htmlAnalysis.sri.eligible - htmlAnalysis.sri.covered);
    resourceInventory.scripts = thirdPartyScripts.slice(0, 25);
    resourceInventory.stylesheets = htmlAnalysis.stylesheets.slice(0, 25);
    resourceInventory.images = htmlAnalysis.images.slice(0, 25);
    resourceInventory.forms = htmlAnalysis.forms.slice(0, 15);
    resourceInventory.sri = {
      covered: htmlAnalysis.sri.covered,
      eligible: htmlAnalysis.sri.eligible,
    };
    if (unverifiedTags > 0) {
      findings.push(
        makeFinding(
          'sri-missing',
          'External scripts or styles are loaded without Subresource Integrity',
          'low',
          'medium',
          `${unverifiedTags} of ${htmlAnalysis.sri.eligible} external <script>/<link> tag(s) had no integrity attribute (${htmlAnalysis.sri.covered} covered).`,
          'Add integrity (and crossorigin) attributes to stable third-party assets where the provider supports it.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Web/Security/Subresource_Integrity'],
          0
        )
      );
    }
    if (htmlAnalysis.generator) {
      findings.push(
        makeFinding(
          'framework-disclosure',
          'Framework or generator metadata is exposed in HTML',
          'low',
          'high',
          `meta generator: ${htmlAnalysis.generator}`,
          'Remove generator metadata in production to reduce passive fingerprinting.',
          webResult.finalUrl,
          ['https://owasp.org/www-project-web-security-testing-guide/'],
          0
        )
      );
    }
    if (sourceMaps.length > 0) {
      findings.push(
        makeFinding(
          'source-map-disclosure',
          'Source map references were exposed in the HTML',
          'low',
          'medium',
          `Source map signal: ${sourceMaps.join(', ')}.`,
          'Ensure production source maps do not expose secrets, internal paths, or proprietary source code.',
          webResult.finalUrl,
          ['https://developer.mozilla.org/docs/Tools/Debugger/How_to/Use_a_source_map'],
          0
        )
      );
    }
  }

  if (deep && fileResults.sitemap.status === 200 && !/<(?:urlset|sitemapindex)\b/i.test(fileResults.sitemap.text)) {
    findings.push(
      makeFinding(
        'sitemap-invalid',
        'sitemap.xml was found but does not resemble a sitemap document',
        'low',
        'medium',
        'The response did not contain a urlset or sitemapindex root element.',
        'Return a valid XML sitemap or remove the stale endpoint.',
        `${targetUrl.origin}/sitemap.xml`,
        ['https://www.sitemaps.org/protocol.html'],
        0
      )
    );
  }

  if (deep) {
    const manifest = standardsResults.find((entry) => entry.key === 'manifest');
    if (manifest && manifest.status === 200) {
      let manifestOk = false;
      try {
        const parsed = JSON.parse(manifest.text) as { name?: unknown; icons?: unknown; start_url?: unknown };
        manifestOk = typeof parsed.name === 'string' || Array.isArray(parsed.icons);
      } catch {
        manifestOk = false;
      }
      if (!manifestOk) {
        findings.push(
          makeFinding(
            'manifest-invalid',
            'Web app manifest is not valid JSON for an installable app',
            'low',
            'medium',
            'manifest.webmanifest responded but did not parse into an object with name or icons.',
            'Serve a valid manifest with name, start_url, and icons, or remove the endpoint.',
            manifest.url,
            ['https://developer.mozilla.org/docs/Web/Manifest'],
            0
          )
        );
      }
    }

    for (const entry of standardsResults) {
      if (entry.status !== 200) continue;
      if (entry.key !== 'assetlinks' && entry.key !== 'appleAppSiteAssociation') continue;
      try {
        JSON.parse(entry.text);
      } catch {
        findings.push(
          makeFinding(
            'standards-file-invalid-json',
            `${entry.key} responded but is not valid JSON`,
            'low',
            'medium',
            `${entry.url} returned a non-JSON body.`,
            'Publish valid JSON for well-known statements, or remove the stale endpoint.',
            entry.url,
            ['https://www.rfc-editor.org/rfc/rfc8615'],
            0
          )
        );
      }
    }
  }

  const maxScore = Object.values(SCORE_WEIGHTS).reduce((sum, value) => sum + value, 0);
  const deducted = findings.reduce((sum, finding) => sum + finding.weight, 0);
  const score = Math.max(0, Math.round((Math.max(0, maxScore - deducted) / maxScore) * 100));
  const grade = scoreToGrade(score);

  checks.push({
    name: 'URL Validation',
    status: dnsResult.success ? 'pass' : 'fail',
    message: dnsResult.success
      ? `Resolved publicly: ${dnsResult.addresses.slice(0, 2).join(', ')}`
      : 'Public DNS resolution failed',
    details: `Hostname: ${hostname}`,
  });
  checks.push({
    name: 'HTTPS Check',
    status: isHttps ? 'pass' : 'fail',
    message: downgradedToHttp
      ? 'HTTPS redirected down to plaintext HTTP.'
      : upgradedToHttps
        ? 'HTTP redirected cleanly to HTTPS.'
        : isHttps
          ? 'HTTPS is used.'
          : 'HTTPS is not used.',
    details: finalUrlObj.toString(),
  });
  checks.push({
    name: 'SSL/TLS Certificate',
    status: tlsResult.success ? 'pass' : 'fail',
    message: tlsResult.success
      ? `${tlsResult.protocol} / ${tlsResult.cipher?.standardName || tlsResult.cipher?.name || 'cipher unavailable'}`
      : tlsResult.error || tlsResult.authorizationError || 'TLS validation failed',
    details: tlsResult.certificateChain?.join(' -> ') || 'No validated certificate chain',
  });
  checks.push({
    name: 'Content Security Policy (CSP)',
    status: !webResult.success ? 'error' : headers['content-security-policy'] ? 'pass' : 'warn',
    message: !webResult.success
      ? 'HTTP response was not retrievable, so CSP could not be evaluated.'
      : headers['content-security-policy']
        ? 'CSP header detected.'
        : 'CSP header is missing.',
    details: headers['content-security-policy'] || 'No Content-Security-Policy header',
  });
  checks.push({
    name: 'HSTS Check',
    status: !isHttps ? 'warn' : !webResult.success ? 'error' : headers['strict-transport-security'] ? 'pass' : 'warn',
    message: !isHttps
      ? 'Target is not served over HTTPS, so HSTS is not applicable.'
      : !webResult.success
        ? 'HTTP response was not retrievable, so HSTS could not be evaluated.'
        : headers['strict-transport-security']
          ? 'HSTS header detected.'
          : 'HSTS header is missing.',
    details: headers['strict-transport-security'] || 'No Strict-Transport-Security header',
  });
  checks.push({
    name: 'X-Frame-Options',
    status: !webResult.success ? 'error' : clickjackingProtected ? 'pass' : 'fail',
    message: !webResult.success
      ? 'HTTP response was not retrievable, so framing protection could not be evaluated.'
      : clickjackingProtected
        ? headers['x-frame-options']
          ? `Header active: ${headers['x-frame-options']}`
          : 'Protected by CSP frame-ancestors.'
        : 'Valid framing protection missing',
    details: 'X-Frame-Options (DENY/SAMEORIGIN) or restrictive frame-ancestors in CSP satisfies this control.',
  });
  checks.push({
    name: 'X-Content-Type-Options',
    status: !webResult.success ? 'error' : nosniffValid ? 'pass' : 'warn',
    message: !webResult.success
      ? 'HTTP response was not retrievable, so nosniff could not be evaluated.'
      : nosniffValid
        ? 'nosniff is active.'
        : 'Header missing or invalid',
    details: headers['x-content-type-options'] || 'No X-Content-Type-Options header',
  });
  const referrerPolicyLeaks =
    referrerPolicy.length > 0 && referrerPolicy.split(',').every((token) => leakyReferrerPolicies.has(token.trim()));
  checks.push({
    name: 'Referrer Policy',
    status: !webResult.success ? 'error' : !referrerPolicy ? 'warn' : referrerPolicyLeaks ? 'warn' : 'pass',
    message: !webResult.success
      ? 'HTTP response was not retrievable, so Referrer-Policy could not be evaluated.'
      : !referrerPolicy
        ? 'Header missing'
        : referrerPolicyLeaks
          ? `Policy leaks referrer data: ${headers['referrer-policy']}`
          : `Policy: ${headers['referrer-policy']}`,
    details: headers['referrer-policy'] || 'No Referrer-Policy header',
  });
  checks.push({
    name: 'CORS Policy Check',
    status: !webResult.success
      ? 'error'
      : corsOrigin === '*' && corsCreds === 'true'
        ? 'fail'
        : corsOrigin
          ? 'warn'
          : 'pass',
    message: !webResult.success
      ? 'HTTP response was not retrievable, so CORS headers could not be evaluated.'
      : corsOrigin
        ? `Access-Control-Allow-Origin: ${corsOrigin}`
        : 'No permissive CORS header detected.',
    details: corsCreds ? `Credentials: ${corsCreds}` : 'Credentials header absent',
  });
  checks.push({
    name: 'Cookie Security Check',
    status: !webResult.success ? 'error' : insecureCookies.length ? 'warn' : 'pass',
    message: !webResult.success
      ? 'HTTP response was not retrievable, so Set-Cookie flags could not be evaluated.'
      : insecureCookies.length
        ? `${insecureCookies.length} cookie(s) missing one or more flags.`
        : 'Observed cookies use Secure, HttpOnly, and SameSite or no cookies were set.',
    details: insecureCookies[0]?.raw || 'No insecure cookie observed in this request.',
  });
  checks.push({
    name: 'robots.txt presence',
    status: robotsText.status === 200 ? 'pass' : 'warn',
    message: `robots.txt: ${robotsText.status === 200 ? 'present' : 'missing'} | security.txt: ${securityText.status === 200 ? 'present' : 'missing'}`,
    details: 'Presence alone is not sufficient; contents were validated separately.',
  });

  if (deep) {
    const posture = dnsResult.posture;
    checks.push({
      name: 'DNS Mail Posture (SPF/DMARC)',
      status: !posture ? 'error' : posture.spf.length > 0 && posture.dmarc ? 'pass' : posture.spf.length > 0 ? 'warn' : 'fail',
      message: posture
        ? `SPF: ${posture.spf.length ? 'present' : 'missing'} | DMARC: ${posture.dmarc ? 'present' : 'missing'} | CAA: ${posture.caa.length ? 'present' : 'missing'}`
        : 'DNS posture could not be collected.',
      details: posture?.dmarc || posture?.spf.join(' | ') || 'No SPF or DMARC record observed.',
    });
    checks.push({
      name: 'TLS Certificate Details',
      status: !tlsResult.details
        ? 'error'
        : !tlsResult.success || tlsResult.details.hostnameCovered === false
          ? 'fail'
          : 'pass',
      message: tlsResult.details
        ? `${tlsResult.details.bits ?? 'n/a'}-bit key, signature ${tlsResult.details.signatureAlgorithm ?? 'unknown'}, ${tlsResult.details.daysRemaining ?? 'n/a'} day(s) remaining`
        : 'Certificate detail was not available.',
      details: tlsResult.details
        ? `SAN: ${tlsResult.details.subjectAltNames.join(', ') || 'none'} | OCSP stapled: ${tlsResult.details.ocspStapled ? 'yes' : 'no'}`
        : 'No certificate detail captured.',
    });
    checks.push({
      name: 'Resource Origin Inventory',
      status: resourceInventory.origins.length ? 'warn' : 'pass',
      message: resourceInventory.origins.length
        ? `${resourceInventory.origins.length} external origin(s) referenced.`
        : 'No external origins were referenced in the returned HTML.',
      details: resourceInventory.origins.slice(0, 8).join(', ') || 'No external origins observed.',
    });
    checks.push({
      name: 'Standards Files',
      status: standardsResults.some((entry) => entry.status === 200) ? 'pass' : 'warn',
      message: `${standardsResults.filter((entry) => entry.status === 200).length}/${standardsResults.length} optional standards file(s) present.`,
      details: standardsResults.map((entry) => `${entry.key}:${entry.status}`).join(' | '),
    });
  }

  const comparison = compareWithBaseline(score, findings, baseline, {
    hostname: hostname.toLowerCase(),
    scanDepth: deep ? 'deep' : 'standard',
  });
  const supportFiles = {
    robots: { status: robotsText.status, found: robotsText.status === 200 },
    securityTxt: { status: securityText.status, found: securityText.status === 200 },
    ...(deep
      ? {
          sitemap: { status: fileResults.sitemap.status, found: fileResults.sitemap.status === 200 },
          changePassword: {
            status: fileResults.changePassword.status,
            found: fileResults.changePassword.status === 200,
          },
        }
      : {}),
  };
  const snapshot: SnapshotInput = {
    headers,
    redirectChain: webResult.redirectChain,
    tls: {
      protocol: tlsResult.protocol || '',
      cipher: tlsResult.cipher?.name || tlsResult.cipher?.standardName || '',
      validTo: tlsResult.validTo || '',
    },
    resourceInventory,
    supportFiles,
  };

  return {
    success: true as const,
    hostname,
    url: targetUrl.toString(),
    finalUrl: webResult.finalUrl,
    score,
    grade,
    checks,
    findings,
    scoring: {
      model: 'weighted-subtractive-v1' as const,
      maxScore,
      documentedWeights: SCORE_WEIGHTS,
    },
    comparison,
    snapshotDiff: diffSnapshot(snapshot, baseline),
    redirectChain: webResult.redirectChain,
    tls: {
      protocol: tlsResult.protocol || '',
      cipher: tlsResult.cipher || null,
      certificateChain: tlsResult.certificateChain || [],
      issuer: tlsResult.issuer || '',
      subject: tlsResult.subject || '',
      validTo: tlsResult.validTo || '',
      details: tlsResult.details ?? null,
    },
    cookies: redactedCookies,
    headers,
    dnsPosture: dnsResult.posture,
    resourceInventory,
    corsProbes,
    standardsFiles: summarizeStandardsFiles(standardsResults),
    supportFiles,
    scanDepth: (deep ? 'deep' : 'standard') as 'standard' | 'deep',
    deepChecks: deep
      ? {
          thirdPartyScripts: resourceInventory.scripts,
          htmlBytes: webResult.body.length,
          sitemapValid:
            fileResults.sitemap.status !== 200 || /<(?:urlset|sitemapindex)\b/i.test(fileResults.sitemap.text),
        }
      : null,
    partial: !webResult.success || !dnsResult.success,
  };
}
