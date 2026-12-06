import { NextResponse } from 'next/server';
import net from 'net';
import tls from 'tls';
import {
  assertAllowedOutboundPort,
  consumeRateLimit,
  errorResponse,
  jsonError,
  normalizeHostname,
  parseJsonBody,
  rateLimitResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';
import {
  certificateKeyType,
  certificateSignatureAlgorithm,
  isWeakCipherSuite,
  isWeakSignatureAlgorithm,
  KEY_MINIMUM_BITS,
} from '@/lib/server/tls-parse';

interface TlsResult {
  cert: ExtendedPeerCertificate;
  protocol: string | null;
  cipher: tls.CipherNameAndProtocol;
  authorized: boolean;
  authorizationError: string | null;
}

type ExtendedPeerCertificate = tls.DetailedPeerCertificate & {
  sigalg?: string;
  asn1Curve?: string;
  nistCurve?: string;
};

interface Finding {
  rule: string;
  impact: string;
  severity: 'low' | 'medium' | 'high';
  scoreDeduction: number;
}

async function getCertificateInfo(hostname: string, port: number): Promise<TlsResult> {
  const [address] = await resolveAndBlockPrivateIp(hostname);
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      {
        host: address,
        port,
        ...(net.isIP(hostname) === 0 ? { servername: hostname } : {}),
        rejectUnauthorized: false,
      },
      () => {
        const cert = socket.getPeerCertificate(true);
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher();
        const authorized = socket.authorized;
        const authorizationError = socket.authorizationError ? String(socket.authorizationError) : null;

        if (!cert || Object.keys(cert).length === 0) {
          socket.destroy();
          reject(new Error('No certificate returned by peer'));
          return;
        }

        socket.destroy();
        resolve({ cert: cert as ExtendedPeerCertificate, protocol, cipher, authorized, authorizationError });
      }
    );

    socket.setTimeout(TIMEOUTS.tlsMs);
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error('TLS handshake connection timed out'));
    });
    socket.on('error', () => {
      socket.destroy();
      reject(new Error('Host offline or TLS handshake failed'));
    });
  });
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ hostname?: unknown; port?: unknown }>(request);
    if (typeof body.hostname !== 'string' || !body.hostname.trim()) {
      return errorResponse('Invalid hostname provided', 400, 'INVALID_HOSTNAME');
    }

    const cleanHost = normalizeHostname(body.hostname);
    const port =
      body.port !== undefined && body.port !== ''
        ? assertAllowedOutboundPort(Number(body.port))
        : 443;

    const rate = await consumeRateLimit(request, cleanHost, {
      endpoint: 'ssl',
      ipLimit: 20,
      targetLimit: 5,
      windowMs: 60_000,
      cooldownMs: 10_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    let resultData: TlsResult;
    try {
      resultData = await getCertificateInfo(cleanHost, port);
    } catch (tlsError) {
      return NextResponse.json(
        {
          success: false,
          errorCode: 'TLS_CONNECTION_FAILED',
          message: `TLS Connection failed: ${tlsError instanceof Error ? tlsError.message : 'Host offline or not supporting TLS'}`,
          error: `TLS Connection failed: ${tlsError instanceof Error ? tlsError.message : 'Host offline or not supporting TLS'}`,
          retryable: true,
        },
        { status: 502 }
      );
    }

    const { cert, protocol, cipher, authorized, authorizationError } = resultData;
    const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
    const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
    const now = new Date();

    const isExpired = validTo ? validTo.getTime() < now.getTime() : false;
    const daysRemaining = validTo
      ? Math.max(0, Math.ceil((validTo.getTime() - now.getTime()) / (1000 * 60 * 60 * 24)))
      : 0;
    const keyType = certificateKeyType(cert);
    const keyStrength = cert.bits || null;
    const sigalg = certificateSignatureAlgorithm(cert) || 'Unknown';
    const isSelfSigned = Boolean(
      cert.issuer && cert.subject && JSON.stringify(cert.issuer) === JSON.stringify(cert.subject)
    );

    let score = 100;
    const findings: Finding[] = [];

    let protocolSafety: 'pass' | 'warn' | 'fail' = 'pass';
    if (protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3') {
      score -= 30;
      protocolSafety = 'fail';
      findings.push({
        rule: 'Deprecated TLS Protocol Version',
        impact: `Negotiated ${protocol}. TLS 1.0 and 1.1 are deprecated due to cryptographic flaws.`,
        severity: 'high',
        scoreDeduction: 30,
      });
    }

    let cipherSafety: 'pass' | 'warn' | 'fail' = 'pass';
    if (cipher?.name) {
      const upperCipher = cipher.name.toUpperCase();
      if (isWeakCipherSuite(upperCipher) || ['CBC', 'SHA1'].some((keyword) => upperCipher.includes(keyword))) {
        score -= 25;
        cipherSafety = 'fail';
        findings.push({
          rule: 'Weak Cipher Suite Detected',
          impact: `Negotiated ${cipher.name}. Contains legacy or vulnerable cryptographic algorithms.`,
          severity: 'high',
          scoreDeduction: 25,
        });
      }
    }

    let keySafety: 'pass' | 'warn' | 'fail' = 'pass';
    const minimumKeyBits = KEY_MINIMUM_BITS[keyType] ?? (cert.asn1Curve || cert.nistCurve ? 256 : 2048);
    if (keyStrength && keyStrength < minimumKeyBits) {
      score -= 20;
      keySafety = 'fail';
      findings.push({
        rule: 'Weak Public Key Length',
        impact:
          keyType === 'ec' || keyType === 'ed25519' || keyType === 'ed448'
            ? `${keyType.toUpperCase()} key has only ${keyStrength} bits. Minimum required is ${minimumKeyBits} bits.`
            : `Public key has only ${keyStrength} bits. Modern RSA deployments require at least ${minimumKeyBits} bits.`,
        severity: 'high',
        scoreDeduction: 20,
      });
    }

    let signatureSafety: 'pass' | 'warn' | 'fail' = 'pass';
    if (isWeakSignatureAlgorithm(sigalg)) {
      score -= 30;
      signatureSafety = 'fail';
      findings.push({
        rule: 'Weak Signature Hash Algorithm',
        impact: `Certificate signed with ${sigalg}. Subject to collision attacks.`,
        severity: 'high',
        scoreDeduction: 30,
      });
    }

    let expirySafety: 'pass' | 'warn' | 'fail' = 'pass';
    if (isExpired) {
      score -= 50;
      expirySafety = 'fail';
      findings.push({
        rule: 'Expired Certificate',
        impact: 'The certificate is expired. Client browsers will block access.',
        severity: 'high',
        scoreDeduction: 50,
      });
    } else if (daysRemaining < 15) {
      score -= 15;
      expirySafety = 'warn';
      findings.push({
        rule: 'Certificate Nearing Expiration',
        impact: `Only ${daysRemaining} days remain before expiration.`,
        severity: 'medium',
        scoreDeduction: 15,
      });
    }

    let trustSafety: 'pass' | 'warn' | 'fail' = 'pass';
    if (!authorized || isSelfSigned) {
      score -= 40;
      trustSafety = 'fail';
      findings.push({
        rule: isSelfSigned ? 'Self-Signed Certificate' : 'Certificate Trust Chain Error',
        impact: isSelfSigned
          ? 'Certificate is self-signed and not trusted by standard web root certificates.'
          : `Certificate trust validation failed: ${authorizationError || 'Unknown authorization error'}.`,
        severity: 'high',
        scoreDeduction: 40,
      });
    }

    score = Math.max(0, score);
    let grade = 'F';
    if (score >= 90) grade = 'A';
    else if (score >= 80) grade = 'B';
    else if (score >= 70) grade = 'C';
    else if (score >= 50) grade = 'D';

    const ocsps = cert.infoAccess?.OCSP || [];
    const caIssuers = cert.infoAccess?.['CA Issuers'] || [];

    return NextResponse.json({
      success: true,
      hostname: cleanHost,
      port,
      keyType,
      subject: cert.subject,
      issuer: cert.issuer,
      validFrom: validFrom?.toISOString(),
      validTo: validTo?.toISOString(),
      isExpired,
      daysRemaining,
      serialNumber: cert.serialNumber,
      fingerprint: cert.fingerprint,
      fingerprint256: cert.fingerprint256,
      bits: keyStrength,
      asn1Curve: cert.asn1Curve || null,
      nistCurve: cert.nistCurve || null,
      protocol,
      cipher: cipher
        ? {
            name: cipher.name,
            version: cipher.version,
            standardName: cipher.standardName,
          }
        : null,
      sigalg,
      authorized,
      authorizationError,
      isSelfSigned,
      ca: cert.ca || false,
      subjectaltname: cert.subjectaltname || null,
      ocspUrls: Array.isArray(ocsps) ? ocsps : [ocsps].filter(Boolean),
      caIssuers: Array.isArray(caIssuers) ? caIssuers : [caIssuers].filter(Boolean),
      audit: {
        score,
        grade,
        findings,
        safetyRatings: {
          protocol: protocolSafety,
          cipher: cipherSafety,
          key: keySafety,
          signature: signatureSafety,
          expiry: expirySafety,
          trust: trustSafety,
        },
      },
    });
  } catch (error) {
    return jsonError(error);
  }
}
