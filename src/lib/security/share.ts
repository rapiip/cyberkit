/**
 * Encrypted report sharing.
 *
 * The report is encrypted in the browser with AES-256-GCM under a random key.
 * Only the ciphertext envelope goes to the server; the key lives in the URL
 * fragment, which browsers never send in an HTTP request. A leaked link without
 * the fragment is useless, and the server cannot read what it stores.
 */

export const SHARE_FORMAT_VERSION = 1;
export const SHARE_MAX_AGE_DAYS = 7;
export const SHARE_MAX_CIPHERTEXT_CHARS = 1_400_000;
export const SHARE_ID_PATTERN = /^[A-Za-z0-9_-]{16}$/;
export const SHARE_DELETE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,64}$/;

export interface ShareEnvelope {
  version: 1;
  ciphertext: string;
  iv: string;
  salt: string;
  timestamp: string;
}

const ALLOWED_ENVELOPE_KEYS = new Set(['version', 'ciphertext', 'iv', 'salt', 'timestamp']);
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

function bytesToBase64Url(bytes: Uint8Array) {
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlToBytes(value: string): Uint8Array {
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (value.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

function bytesToBase64(bytes: Uint8Array) {
  let binary = '';
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function isValidBase64ByteLength(value: string, expectedBytes?: number): boolean {
  if (!value || value.length % 4 !== 0 || !BASE64_PATTERN.test(value)) return false;
  if (expectedBytes === undefined) return true;
  try {
    return base64ToBytes(value).byteLength === expectedBytes;
  } catch {
    return false;
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.slice().buffer as ArrayBuffer;
}

async function importShareKey(rawKey: Uint8Array) {
  if (rawKey.length !== 32) throw new Error('Share key must be 32 bytes.');
  return crypto.subtle.importKey('raw', toArrayBuffer(rawKey), { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

export interface CreatedShare {
  envelope: ShareEnvelope;
  key: string;
}

export async function createShareEnvelope(data: unknown): Promise<CreatedShare> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(data));
  try {
    const key = await importShareKey(rawKey);
    const ciphertext = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: new TextEncoder().encode(`cyberkit-share:v${SHARE_FORMAT_VERSION}`),
        tagLength: 128,
      },
      key,
      plaintext
    );
    return {
      envelope: {
        version: SHARE_FORMAT_VERSION,
        ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
        iv: bytesToBase64(iv),
        salt: bytesToBase64(salt),
        timestamp: new Date().toISOString(),
      },
      key: bytesToBase64Url(rawKey),
    };
  } finally {
    plaintext.fill(0);
    rawKey.fill(0);
  }
}

export function isShareEnvelope(value: unknown): value is ShareEnvelope {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const envelope = value as Record<string, unknown>;
  const keys = Object.keys(envelope);
  if (keys.length !== ALLOWED_ENVELOPE_KEYS.size || keys.some((key) => !ALLOWED_ENVELOPE_KEYS.has(key))) {
    return false;
  }
  return (
    envelope.version === SHARE_FORMAT_VERSION &&
    typeof envelope.ciphertext === 'string' &&
    envelope.ciphertext.length >= 24 &&
    envelope.ciphertext.length <= SHARE_MAX_CIPHERTEXT_CHARS &&
    isValidBase64ByteLength(envelope.ciphertext) &&
    typeof envelope.iv === 'string' &&
    isValidBase64ByteLength(envelope.iv, 12) &&
    typeof envelope.salt === 'string' &&
    isValidBase64ByteLength(envelope.salt, 16) &&
    typeof envelope.timestamp === 'string' &&
    !Number.isNaN(Date.parse(envelope.timestamp))
  );
}

export async function decryptShareEnvelope<T>(envelope: ShareEnvelope, shareKey: string): Promise<T> {
  if (!isShareEnvelope(envelope)) throw new Error('This share link is malformed or no longer supported.');
  const rawKey = base64UrlToBytes(shareKey);
  let bytes: Uint8Array | null = null;
  try {
    const key = await importShareKey(rawKey);
    const plaintext = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(base64ToBytes(envelope.iv)),
        additionalData: new TextEncoder().encode(`cyberkit-share:v${envelope.version}`),
        tagLength: 128,
      },
      key,
      toArrayBuffer(base64ToBytes(envelope.ciphertext))
    );
    bytes = new Uint8Array(plaintext);
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as T;
  } finally {
    bytes?.fill(0);
    rawKey.fill(0);
  }
}

export function shareUrl(origin: string, id: string, key: string) {
  return `${origin.replace(/\/$/, '')}/share/${encodeURIComponent(id)}#key=${key}`;
}
