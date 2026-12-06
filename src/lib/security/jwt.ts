export type JwtVerificationStatus = 'not-requested' | 'verified' | 'failed' | 'unsupported';

export interface JwtWarning {
  id: string;
  message: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}

export interface JwtInspectionOptions {
  nowSeconds?: number;
  clockSkewSeconds?: number;
  secret?: string;
  publicKeyPem?: string;
  jwksJson?: string;
}

function base64UrlToBytes(segment: string, allowEmpty = false): Uint8Array {
  if (!segment && allowEmpty) return new Uint8Array();
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment) || segment.length % 4 === 1) {
    throw new Error('JWT segment is not strict unpadded Base64URL.');
  }
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(segment.length / 4) * 4, '=');
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new Error('JWT segment contains invalid Base64URL data.');
  }
  const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
  if (bytesToBase64Url(bytes) !== segment) {
    throw new Error('JWT segment is not canonically encoded Base64URL.');
  }
  return bytes;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer as ArrayBuffer;
}

function parseJsonObject(segment: string, label: string): Record<string, unknown> {
  const bytes = base64UrlToBytes(segment);
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new Error(`${label} is not valid UTF-8.`);
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(`${label} is not valid JSON.`);
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be a JSON object.`);
  }
  return value as Record<string, unknown>;
}

function numericClaim(payload: Record<string, unknown>, name: string): number | undefined {
  const value = payload[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`JWT claim "${name}" must be a finite NumericDate.`);
  }
  return value;
}

function stringClaim(payload: Record<string, unknown>, name: string): string | undefined {
  const value = payload[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string') throw new Error(`JWT claim "${name}" must be a string.`);
  return value;
}

function audienceClaim(payload: Record<string, unknown>): string | string[] | undefined {
  const value = payload.aud;
  if (value === undefined) return undefined;
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && value.every((item) => typeof item === 'string')) return value;
  throw new Error('JWT claim "aud" must be a string or an array of strings.');
}

function maskValue(value: unknown): unknown {
  if (typeof value === 'string') {
    if (value.length <= 4) return '***';
    return `${value.slice(0, 2)}***${value.slice(-2)}`;
  }
  if (Array.isArray(value)) return value.map(maskValue);
  if (value && typeof value === 'object') return redactClaims(value as Record<string, unknown>);
  return value;
}

function redactUnknown(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactUnknown);
  if (value && typeof value === 'object') return redactClaims(value as Record<string, unknown>);
  return value;
}

function redactClaims(payload: Record<string, unknown>): Record<string, unknown> {
  const sensitiveKey = /(^sub$|^jti$|email|phone|address|name|token|secret|password|session|account)/i;
  return Object.fromEntries(
    Object.entries(payload).map(([key, value]) => {
      if (sensitiveKey.test(key)) return [key, maskValue(value)];
      return [key, redactUnknown(value)];
    })
  );
}

const STRONG_JWT_ALGORITHMS = new Set([
  'HS256', 'HS384', 'HS512',
  'RS256', 'RS384', 'RS512',
  'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512',
  'EdDSA',
]);
const VERIFIABLE_JWT_ALGORITHMS = new Set([
  'HS256', 'HS384', 'HS512',
  'RS256', 'RS384', 'RS512',
  'PS256', 'PS384', 'PS512',
  'ES256', 'ES384', 'ES512',
]);
const DEPRECATED_JWT_ALGORITHMS = new Set(['HS1', 'RS1', 'ES1', 'MD5']);

function pemToBytes(pem: string): Uint8Array {
  const trimmed = pem.trim();
  if (/-----BEGIN RSA PUBLIC KEY-----/i.test(trimmed)) {
    throw new Error('PKCS#1 RSA PUBLIC KEY PEM is not directly supported by WebCrypto; convert it to SubjectPublicKeyInfo (BEGIN PUBLIC KEY) format.');
  }
  if (/-----BEGIN CERTIFICATE-----/i.test(trimmed)) {
    throw new Error('X.509 CERTIFICATE PEM was provided; extract the SPKI public key (BEGIN PUBLIC KEY) or paste a JWKS.');
  }
  const normalized = trimmed
    .replace(/-----BEGIN PUBLIC KEY-----/g, '')
    .replace(/-----END PUBLIC KEY-----/g, '')
    .replace(/\s+/g, '');
  if (!normalized) throw new Error('Public key must be an SPKI PEM public key.');
  try {
    return Uint8Array.from(atob(normalized), (character) => character.charCodeAt(0));
  } catch {
    throw new Error('Public key PEM contains invalid Base64.');
  }
}

function algorithmHash(algorithm: string): 'SHA-256' | 'SHA-384' | 'SHA-512' | null {
  if (algorithm.endsWith('256')) return 'SHA-256';
  if (algorithm.endsWith('384')) return 'SHA-384';
  if (algorithm.endsWith('512')) return 'SHA-512';
  return null;
}

function ecdsaCurveForAlg(algorithm: string): 'P-256' | 'P-384' | 'P-521' | null {
  if (algorithm === 'ES256') return 'P-256';
  if (algorithm === 'ES384') return 'P-384';
  if (algorithm === 'ES512') return 'P-521';
  return null;
}

function pssSaltLength(hash: 'SHA-256' | 'SHA-384' | 'SHA-512'): number {
  if (hash === 'SHA-256') return 32;
  if (hash === 'SHA-384') return 48;
  return 64;
}

function selectJwk(
  jwksJson: string,
  kid: unknown,
  expectedKty: 'RSA' | 'EC'
): JsonWebKey & { kid?: string; use?: string } {
  const parsed = JSON.parse(jwksJson) as {
    keys?: Array<JsonWebKey & { kid?: string; use?: string }>;
  };
  if (!Array.isArray(parsed.keys) || parsed.keys.length === 0) {
    throw new Error('JWKS must contain a non-empty keys array.');
  }
  const sigCandidates = parsed.keys.filter(
    (candidate) => candidate.use !== 'enc' && (!candidate.kty || candidate.kty === expectedKty)
  );
  if (typeof kid === 'string' && kid.length > 0) {
    const matched = sigCandidates.find((candidate) => candidate.kid === kid);
    if (!matched) {
      throw new Error(`No ${expectedKty} signing key with kid="${kid}" found in JWKS.`);
    }
    return matched;
  }
  const fallback = sigCandidates.find((candidate) => candidate.use === 'sig') ?? sigCandidates[0];
  if (!fallback) {
    throw new Error(`JWKS does not contain a compatible ${expectedKty} verification key.`);
  }
  return fallback;
}

async function verifySignature(
  algorithm: string,
  kid: unknown,
  signingInput: Uint8Array,
  signature: Uint8Array,
  options: JwtInspectionOptions
): Promise<{ status: JwtVerificationStatus; message: string }> {
  const requested = Boolean(options.secret || options.publicKeyPem || options.jwksJson);
  if (!requested) return { status: 'not-requested', message: 'Signature was not verified.' };
  if (algorithm.toLowerCase() === 'none') {
    return { status: 'failed', message: 'Unsigned tokens cannot pass signature verification.' };
  }

  const hash = algorithmHash(algorithm);
  if (!hash || !VERIFIABLE_JWT_ALGORITHMS.has(algorithm)) {
    return { status: 'unsupported', message: `Verification for ${algorithm} is not supported.` };
  }

  try {
    let key: CryptoKey;
    let verifyAlgorithm: AlgorithmIdentifier | RsaPssParams | EcdsaParams;

    if (algorithm.startsWith('HS')) {
      if (!options.secret) return { status: 'failed', message: `${algorithm} requires a shared secret.` };
      key = await crypto.subtle.importKey(
        'raw',
        new TextEncoder().encode(options.secret),
        { name: 'HMAC', hash },
        false,
        ['verify']
      );
      verifyAlgorithm = { name: 'HMAC' };
    } else if (algorithm.startsWith('RS') || algorithm.startsWith('PS')) {
      const algName = algorithm.startsWith('PS') ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5';
      const importAlgorithm = { name: algName, hash };
      if (options.jwksJson) {
        const jwk = selectJwk(options.jwksJson, kid, 'RSA');
        key = await crypto.subtle.importKey('jwk', jwk, importAlgorithm, false, ['verify']);
      } else if (options.publicKeyPem) {
        key = await crypto.subtle.importKey(
          'spki',
          toArrayBuffer(pemToBytes(options.publicKeyPem)),
          importAlgorithm,
          false,
          ['verify']
        );
      } else {
        return { status: 'failed', message: `${algorithm} requires an SPKI public key or JWKS.` };
      }
      verifyAlgorithm = algName === 'RSA-PSS' ? { name: 'RSA-PSS', saltLength: pssSaltLength(hash) } : { name: 'RSASSA-PKCS1-v1_5' };
    } else if (algorithm.startsWith('ES')) {
      const namedCurve = ecdsaCurveForAlg(algorithm);
      if (!namedCurve) return { status: 'unsupported', message: `Verification for ${algorithm} is not supported.` };
      const importAlgorithm: EcKeyImportParams = { name: 'ECDSA', namedCurve };
      if (options.jwksJson) {
        const jwk = selectJwk(options.jwksJson, kid, 'EC');
        key = await crypto.subtle.importKey('jwk', jwk, importAlgorithm, false, ['verify']);
      } else if (options.publicKeyPem) {
        key = await crypto.subtle.importKey(
          'spki',
          toArrayBuffer(pemToBytes(options.publicKeyPem)),
          importAlgorithm,
          false,
          ['verify']
        );
      } else {
        return { status: 'failed', message: `${algorithm} requires an EC SPKI public key or JWKS.` };
      }
      verifyAlgorithm = { name: 'ECDSA', hash };
    } else {
      return { status: 'unsupported', message: `Verification for ${algorithm} is not supported.` };
    }

    const verified = await crypto.subtle.verify(
      verifyAlgorithm,
      key,
      toArrayBuffer(signature),
      toArrayBuffer(signingInput)
    );
    return verified
      ? { status: 'verified', message: 'Signature cryptographically verified.' }
      : { status: 'failed', message: 'Signature verification failed.' };
  } catch (error) {
    return {
      status: 'failed',
      message: error instanceof Error ? error.message : 'Signature verification failed.',
    };
  }
}

export async function inspectJwt(token: string, options: JwtInspectionOptions = {}) {
  const parts = token.trim().split('.');
  if (parts.length !== 3) throw new Error('JWT must contain exactly three dot-separated segments.');
  const [headerSegment, payloadSegment, signatureSegment] = parts;
  const header = parseJsonObject(headerSegment, 'JWT header');
  const payload = parseJsonObject(payloadSegment, 'JWT payload');
  const algorithm = header.alg;
  if (typeof algorithm !== 'string' || !algorithm) throw new Error('JWT header "alg" must be a non-empty string.');

  const signature = base64UrlToBytes(signatureSegment, true);
  const now = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const rawSkew = options.clockSkewSeconds;
  const skew =
    typeof rawSkew === 'number' && Number.isFinite(rawSkew)
      ? Math.min(Math.max(Math.trunc(rawSkew), 0), 3600)
      : 60;
  const exp = numericClaim(payload, 'exp');
  const nbf = numericClaim(payload, 'nbf');
  const iat = numericClaim(payload, 'iat');
  const iss = stringClaim(payload, 'iss');
  const sub = stringClaim(payload, 'sub');
  const jti = stringClaim(payload, 'jti');
  const aud = audienceClaim(payload);
  const warnings: JwtWarning[] = [];

  if (algorithm.toLowerCase() === 'none') {
    warnings.push({
      id: 'alg-none',
      message:
        signature.length > 0
          ? `alg=${algorithm} declares an unsigned token yet includes a non-empty signature segment.`
          : `alg=${algorithm} declares an unsigned token.`,
      severity: 'critical',
    });
  } else if (!signature.length) {
    warnings.push({ id: 'missing-signature', message: 'Signed algorithm has an empty signature.', severity: 'critical' });
  }

  if (DEPRECATED_JWT_ALGORITHMS.has(algorithm.toUpperCase())) {
    warnings.push({ id: 'weak-algorithm', message: `Algorithm ${algorithm} is deprecated and must not be accepted.`, severity: 'high' });
  } else if (algorithm.toLowerCase() !== 'none' && !STRONG_JWT_ALGORITHMS.has(algorithm)) {
    warnings.push({ id: 'weak-algorithm', message: `Algorithm ${algorithm} is unknown or unsupported by this inspector.`, severity: 'high' });
  } else if (algorithm.toLowerCase() !== 'none' && !VERIFIABLE_JWT_ALGORITHMS.has(algorithm)) {
    warnings.push({
      id: 'unverified-algorithm',
      message: `Algorithm ${algorithm} is acceptable, but this inspector only verifies HS*/RS*/PS*/ES* signatures.`,
      severity: 'info',
    });
  }

  // Header injection & key-confusion risk indicators
  for (const dangerousHeader of ['jku', 'x5u', 'jwk'] as const) {
    if (header[dangerousHeader] !== undefined) {
      warnings.push({
        id: `header-${dangerousHeader}`,
        message: `Token header includes "${dangerousHeader}", which can enable remote key injection or SSRF if the verifier trusts header-embedded keys.`,
        severity: 'high',
      });
    }
  }
  if (typeof header.kid === 'string' && (/(\.\.[\\/]|['";]|--|\x00)/.test(header.kid) || header.kid.startsWith('/'))) {
    warnings.push({
      id: 'suspicious-kid',
      message: 'Token "kid" header contains path-traversal or injection metacharacters.',
      severity: 'high',
    });
  }

  if (exp === undefined) {
    warnings.push({ id: 'missing-exp', message: 'Token has no exp claim.', severity: 'medium' });
  } else if (exp < now - skew) {
    warnings.push({ id: 'expired', message: `Token expired at ${new Date(exp * 1000).toISOString()}.`, severity: 'high' });
  } else if (exp < now) {
    warnings.push({ id: 'expiry-skew', message: 'Token is expired by wall clock but remains inside the configured skew window.', severity: 'low' });
  }
  if (nbf !== undefined && nbf > now + skew) {
    warnings.push({ id: 'not-before', message: `Token is not active until ${new Date(nbf * 1000).toISOString()}.`, severity: 'high' });
  }
  if (iat !== undefined && iat > now + skew) {
    warnings.push({ id: 'future-iat', message: 'iat is in the future beyond the configured clock skew.', severity: 'medium' });
  }
  if (iat !== undefined && exp !== undefined) {
    const lifetime = exp - iat;
    if (lifetime < 0) {
      warnings.push({ id: 'negative-lifetime', message: 'exp occurs before iat.', severity: 'high' });
    } else if (lifetime > 86_400) {
      warnings.push({ id: 'suspicious-lifetime', message: `Token lifetime is ${Math.round(lifetime / 3600)} hours.`, severity: 'medium' });
    }
  }

  const signingInput = new TextEncoder().encode(`${headerSegment}.${payloadSegment}`);
  const verification = await verifySignature(algorithm, header.kid, signingInput, signature, options);
  if (verification.status === 'failed') {
    warnings.push({ id: 'signature-failed', message: verification.message, severity: 'critical' });
  } else if (verification.status === 'unsupported') {
    warnings.push({ id: 'signature-unsupported', message: verification.message, severity: 'high' });
  }

  const maskedSub = sub === undefined ? undefined : String(maskValue(sub));
  const maskedJti = jti === undefined ? undefined : String(maskValue(jti));
  return {
    header,
    payload: redactClaims(payload),
    claims: {
      exp,
      nbf,
      iat,
      iss,
      aud,
      sub: maskedSub,
      jti: maskedJti,
    },
    algorithm,
    clockSkewSeconds: skew,
    verification,
    warnings,
  };
}
