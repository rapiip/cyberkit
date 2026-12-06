import { createHash, randomBytes, timingSafeEqual } from 'crypto';
import { NextResponse } from 'next/server';
import {
  consumeRateLimit,
  errorResponse,
  jsonError,
  parseJsonBody,
  PublicTargetError,
  rateLimitResponse,
} from '@/lib/server/scanner';
import { kvDel, kvGetJson, kvSetJson } from '@/lib/server/kv';
import {
  isShareEnvelope,
  SHARE_FORMAT_VERSION,
  SHARE_MAX_AGE_DAYS,
  type ShareEnvelope,
} from '@/lib/security/share';

/**
 * Encrypted share storage.
 *
 * The browser encrypts the report before it reaches this route, so the server
 * only ever holds ciphertext. The decryption key travels in the URL fragment and
 * is never sent here. Records expire automatically and require the creator's
 * delete capability token (`x-share-delete-token`) for early revocation.
 */

const SHARE_KEY_PREFIX = `cyberkit:share:v${SHARE_FORMAT_VERSION}:`;
const SHARE_ID_PATTERN = /^[A-Za-z0-9_-]{16}$/;
const DELETE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,64}$/;
const SHARE_MAX_REQUEST_BYTES = 1024 * 1024;

interface StoredShareRecord {
  storageVersion: 1;
  envelope: ShareEnvelope;
  deleteTokenHash: string;
}

function shareTtlSeconds() {
  return SHARE_MAX_AGE_DAYS * 86_400;
}

function hashDeleteToken(token: string) {
  return createHash('sha256').update(token).digest('hex');
}

function tokenMatchesHash(expectedHex: string, suppliedToken: string) {
  if (!/^[0-9a-f]{64}$/.test(expectedHex)) return false;
  const expected = Buffer.from(expectedHex, 'hex');
  const actual = Buffer.from(hashDeleteToken(suppliedToken), 'hex');
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function isStoredShareRecord(value: unknown): value is StoredShareRecord {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const candidate = value as Partial<StoredShareRecord>;
  return (
    candidate.storageVersion === 1 &&
    isShareEnvelope(candidate.envelope) &&
    typeof candidate.deleteTokenHash === 'string' &&
    /^[0-9a-f]{64}$/.test(candidate.deleteTokenHash)
  );
}

function extractEnvelope(stored: unknown): ShareEnvelope | null {
  if (isStoredShareRecord(stored)) return stored.envelope;
  if (isShareEnvelope(stored)) return stored;
  return null;
}

export async function GET(request: Request) {
  try {
    const id = new URL(request.url).searchParams.get('id') ?? '';
    if (!SHARE_ID_PATTERN.test(id)) {
      return errorResponse('Share ID is invalid.', 400, 'INVALID_SHARE_ID');
    }
    const rate = await consumeRateLimit(request, id, {
      endpoint: 'share-read',
      ipLimit: 60,
      targetLimit: 30,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const stored = await kvGetJson<unknown>(`${SHARE_KEY_PREFIX}${id}`);
    const envelope = extractEnvelope(stored);
    if (!envelope) {
      return errorResponse('This share link has expired or does not exist.', 404, 'SHARE_NOT_FOUND');
    }
    return NextResponse.json(
      { success: true, id, envelope },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ envelope?: unknown }>(request, SHARE_MAX_REQUEST_BYTES);
    if (Object.keys(body).some((key) => key !== 'envelope')) {
      throw new PublicTargetError(
        'Share creation accepts only an encrypted envelope.',
        400,
        'INVALID_SHARE_REQUEST'
      );
    }
    if (!isShareEnvelope(body.envelope)) {
      throw new PublicTargetError('Encrypted share envelope is invalid.', 400, 'INVALID_SHARE_ENVELOPE');
    }
    const rate = await consumeRateLimit(request, 'share-write', {
      endpoint: 'share-write',
      ipLimit: 20,
      targetLimit: 10,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const id = randomBytes(12).toString('base64url');
    const deleteToken = randomBytes(32).toString('base64url');
    const ttlSeconds = shareTtlSeconds();
    const serverStampedEnvelope: ShareEnvelope = {
      version: SHARE_FORMAT_VERSION,
      ciphertext: body.envelope.ciphertext,
      iv: body.envelope.iv,
      salt: body.envelope.salt,
      timestamp: new Date().toISOString(),
    };
    const record: StoredShareRecord = {
      storageVersion: 1,
      envelope: serverStampedEnvelope,
      deleteTokenHash: hashDeleteToken(deleteToken),
    };
    await kvSetJson(`${SHARE_KEY_PREFIX}${id}`, record, ttlSeconds);

    return NextResponse.json(
      {
        success: true,
        id,
        deleteToken,
        expiresAt: new Date(Date.now() + ttlSeconds * 1000).toISOString(),
        version: SHARE_FORMAT_VERSION,
      },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}

export async function DELETE(request: Request) {
  try {
    const id = new URL(request.url).searchParams.get('id') ?? '';
    if (!SHARE_ID_PATTERN.test(id)) {
      return errorResponse('Share ID is invalid.', 400, 'INVALID_SHARE_ID');
    }
    const rate = await consumeRateLimit(request, id, {
      endpoint: 'share-delete',
      ipLimit: 20,
      targetLimit: 10,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const deleteToken = (request.headers.get('x-share-delete-token') ?? '').trim();
    if (!DELETE_TOKEN_PATTERN.test(deleteToken)) {
      return errorResponse(
        'A valid x-share-delete-token header is required to revoke a shared report.',
        403,
        'SHARE_DELETE_UNAUTHORIZED'
      );
    }

    const storageKey = `${SHARE_KEY_PREFIX}${id}`;
    const stored = await kvGetJson<unknown>(storageKey);
    if (!stored) {
      return errorResponse('This share link has expired or does not exist.', 404, 'SHARE_NOT_FOUND');
    }
    if (!isStoredShareRecord(stored) || !tokenMatchesHash(stored.deleteTokenHash, deleteToken)) {
      return errorResponse(
        'Invalid delete token for this shared report.',
        403,
        'SHARE_DELETE_UNAUTHORIZED'
      );
    }

    await kvDel(storageKey);
    return NextResponse.json(
      { success: true, id },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}
