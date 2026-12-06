import tls from 'tls';

export type CertificateKeyType = 'rsa' | 'ec' | 'dsa' | 'ed25519' | 'ed448' | 'unknown';

/**
 * Minimum acceptable key size per algorithm.
 *
 * A single 2048-bit threshold is wrong for EC certificates: a P-256 key is 256
 * bits and strong, while a 256-bit RSA key would be broken.
 */
export const KEY_MINIMUM_BITS: Record<CertificateKeyType, number | null> = {
  rsa: 2048,
  dsa: 2048,
  ec: 256,
  ed25519: 256,
  ed448: 456,
  unknown: null,
};

/** DER-encoded algorithm identifier OIDs that may prefix a SubjectPublicKeyInfo. */
const SPKI_ALGORITHM_OIDS: Array<{ der: string; type: CertificateKeyType }> = [
  { der: '06092a864886f70d010101', type: 'rsa' },
  { der: '06072a8648ce3d0201', type: 'ec' },
  { der: '06072a8648ce380401', type: 'dsa' },
  { der: '06032b6570', type: 'ed25519' },
  { der: '06032b6571', type: 'ed448' },
];

/** Mapping from dotted OID string to standard X.509 signature algorithm name. */
const SIGNATURE_OID_NAMES: Record<string, string> = {
  '1.2.840.113549.1.1.2': 'md2WithRSAEncryption',
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'rsassaPss',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.2.840.10040.4.3': 'dsa-with-sha1',
  '2.16.840.1.101.3.4.3.2': 'dsa-with-sha256',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
};

interface DerElement {
  tag: number;
  contentStart: number;
  contentEnd: number;
  nextOffset: number;
}

function readDerElement(buffer: Buffer, offset: number, end = buffer.length): DerElement | null {
  if (offset >= end || offset + 2 > end) return null;
  const tag = buffer[offset];
  const lengthByte = buffer[offset + 1];
  let length = 0;
  let headerLength = 2;

  if ((lengthByte & 0x80) === 0) {
    length = lengthByte;
  } else {
    const octets = lengthByte & 0x7f;
    if (octets === 0 || octets > 4 || offset + 2 + octets > end) return null;
    for (let index = 0; index < octets; index += 1) {
      length = (length << 8) | buffer[offset + 2 + index];
    }
    headerLength = 2 + octets;
  }

  const contentStart = offset + headerLength;
  const contentEnd = contentStart + length;
  if (contentEnd > end) return null;
  return { tag, contentStart, contentEnd, nextOffset: contentEnd };
}

function decodeDerOid(buffer: Buffer, start: number, end: number): string | null {
  if (start >= end) return null;
  const first = buffer[start];
  const parts = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let index = start + 1; index < end; index += 1) {
    const byte = buffer[index];
    value = value * 128 + (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
  }
  return parts.join('.');
}

/**
 * Extracts the X.509 Certificate.signatureAlgorithm OID from a DER-encoded
 * certificate buffer (`cert.raw`).
 *
 * Node's `tls.DetailedPeerCertificate` does not populate a `sigalg` field in
 * production, so relying on `cert.sigalg` caused MD5/SHA-1 checks to never
 * fire. This reads the outer Certificate SEQUENCE:
 *   SEQUENCE { tbsCertificate, signatureAlgorithm SEQUENCE { OID, ... }, signatureValue }
 */
export function parseSignatureAlgorithmFromDer(raw: Buffer | undefined): string | null {
  if (!raw || raw.length < 16) return null;
  const outer = readDerElement(raw, 0, raw.length);
  if (!outer || outer.tag !== 0x30) return null;

  const tbs = readDerElement(raw, outer.contentStart, outer.contentEnd);
  if (!tbs || tbs.tag !== 0x30) return null;

  const sigAlgSeq = readDerElement(raw, tbs.nextOffset, outer.contentEnd);
  if (!sigAlgSeq || sigAlgSeq.tag !== 0x30) return null;

  const oidEl = readDerElement(raw, sigAlgSeq.contentStart, sigAlgSeq.contentEnd);
  if (!oidEl || oidEl.tag !== 0x06) return null;

  const oid = decodeDerOid(raw, oidEl.contentStart, oidEl.contentEnd);
  if (!oid) return null;
  return SIGNATURE_OID_NAMES[oid] ?? oid;
}

export function certificateSignatureAlgorithm(cert: tls.PeerCertificate): string | null {
  const fromDer = parseSignatureAlgorithmFromDer(cert.raw);
  if (fromDer) return fromDer;
  const mocked = (cert as unknown as { sigalg?: unknown }).sigalg;
  return typeof mocked === 'string' && mocked.trim() ? mocked.trim() : null;
}

export function certificateKeyType(cert: tls.PeerCertificate): CertificateKeyType {
  if (cert.asn1Curve || cert.nistCurve) return 'ec';
  if (cert.pubkey && cert.pubkey.length > 0) {
    const der = Buffer.from(cert.pubkey).toString('hex');
    for (const entry of SPKI_ALGORITHM_OIDS) {
      if (der.includes(entry.der)) return entry.type;
    }
  }
  if (cert.modulus || cert.exponent) return 'rsa';
  return 'unknown';
}

export function isWeakCipherSuite(cipherName: string): boolean {
  return /\b(RC4|3DES|DES|NULL|EXPORT|MD5)\b/i.test(cipherName);
}

export function isWeakSignatureAlgorithm(sigalg: string | null): boolean {
  return Boolean(sigalg && /(md2|md5|sha1|sha-1)/i.test(sigalg));
}
