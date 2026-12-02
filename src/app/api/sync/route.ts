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
import {
  CLOUD_SYNC_FORMAT_VERSION,
  isSyncEnvelopeExpired,
  isEncryptedSyncEnvelope,
  syncEnvelopeExpiresAt,
  type EncryptedSyncEnvelope,
} from '@/lib/security/cloud-sync';

const DEFAULT_RETENTION_DAYS = 30;
const SYNC_MAX_REQUEST_BYTES = 7 * 1024 * 1024;
const SYNC_RECORD_VERSION = 1;
const WRITE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const WRITE_TOKEN_HASH_PATTERN = /^[0-9a-f]{64}$/;
const REPLACE_SYNC_RECORD_SCRIPT = `
local existing = redis.call('GET', KEYS[1])
if not existing then return 'MISSING' end
if existing ~= ARGV[1] then return 'CHANGED' end
redis.call('SET', KEYS[1], ARGV[2], 'EX', tonumber(ARGV[3]))
return 'UPDATED'
`;

interface StoredSyncRecord {
  storageVersion: typeof SYNC_RECORD_VERSION;
  envelope: EncryptedSyncEnvelope;
  writeTokenHash: string;
}

function redisConfig() {
  const url = process.env.UPSTASH_REDIS_REST_URL;
  const token = process.env.UPSTASH_REDIS_REST_TOKEN;
  return url && token ? { url: url.replace(/\/$/, ''), token } : null;
}

function retentionSeconds() {
  const requestedDays = Number(process.env.CLOUD_SYNC_RETENTION_DAYS) || DEFAULT_RETENTION_DAYS;
  return Math.min(Math.max(Math.round(requestedDays), 1), 90) * 86_400;
}

function normalizeSyncId(value: unknown) {
  const syncId = typeof value === 'string' ? value.trim() : '';
  if (!/^[A-Za-z0-9._-]{8,128}$/.test(syncId)) {
    throw new PublicTargetError(
      'Sync ID must be 8-128 characters using letters, numbers, dot, underscore, or hyphen.',
      400,
      'INVALID_SYNC_ID'
    );
  }
  return syncId;
}

function syncStorageKey(syncId: string) {
  return `cyberkit:sync:v${CLOUD_SYNC_FORMAT_VERSION}:${createHash('sha256').update(syncId).digest('hex')}`;
}

function normalizeWriteToken(value: unknown) {
  if (value === undefined || value === null || value === '') return null;
  const token = typeof value === 'string' ? value.trim() : '';
  if (!WRITE_TOKEN_PATTERN.test(token)) {
    throw new PublicTargetError('Backup write key is invalid.', 400, 'INVALID_SYNC_WRITE_KEY');
  }
  return token;
}

function hashWriteToken(token: string) {
  return createHash('sha256').update(token).digest('hex');
}

function writeTokenMatches(expectedHash: string, token: string) {
  const expected = Buffer.from(expectedHash, 'hex');
  const actual = Buffer.from(hashWriteToken(token), 'hex');
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function isStoredSyncRecord(value: unknown): value is StoredSyncRecord {
  if (!value || typeof value !== 'object') return false;
  const record = value as Partial<StoredSyncRecord>;
  return (
    record.storageVersion === SYNC_RECORD_VERSION &&
    isEncryptedSyncEnvelope(record.envelope) &&
    typeof record.writeTokenHash === 'string' &&
    WRITE_TOKEN_HASH_PATTERN.test(record.writeTokenHash)
  );
}

function parseStoredValue(stored: string) {
  return JSON.parse(stored) as unknown;
}

function envelopeFromStoredValue(value: unknown) {
  if (isStoredSyncRecord(value)) return value.envelope;
  if (isEncryptedSyncEnvelope(value)) return value;
  return null;
}

function storedRecord(envelope: EncryptedSyncEnvelope, writeTokenHash: string): StoredSyncRecord {
  return {
    storageVersion: SYNC_RECORD_VERSION,
    envelope,
    writeTokenHash,
  };
}

async function redisCommand<T>(command: unknown[]) {
  const config = redisConfig();
  if (!config) throw new Error('Cloud sync storage is not configured.');
  const response = await fetch(`${config.url}/pipeline`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify([command]),
  });
  if (!response.ok) throw new Error(`Cloud sync storage returned HTTP ${response.status}`);
  const payload = (await response.json()) as [{ result?: T; error?: string }];
  if (payload[0]?.error) throw new Error(payload[0].error);
  return payload[0]?.result ?? null;
}

function serverEnvelope(envelope: EncryptedSyncEnvelope): EncryptedSyncEnvelope {
  return {
    version: CLOUD_SYNC_FORMAT_VERSION,
    ciphertext: envelope.ciphertext,
    iv: envelope.iv,
    salt: envelope.salt,
    timestamp: new Date().toISOString(),
  };
}

export async function POST(request: Request) {
  try {
    if (!redisConfig()) {
      return errorResponse('Cloud sync storage is not configured.', 503, 'SYNC_NOT_CONFIGURED', true);
    }
    const body = await parseJsonBody<{ syncId?: unknown }>(request);
    if (Object.keys(body).some((key) => key !== 'syncId')) {
      throw new PublicTargetError('Cloud restore accepts only a Sync ID.', 400, 'INVALID_SYNC_REQUEST');
    }
    const syncId = normalizeSyncId(body.syncId);
    const storageKey = syncStorageKey(syncId);
    const rate = await consumeRateLimit(request, storageKey, {
      endpoint: 'sync-read',
      ipLimit: 30,
      targetLimit: 20,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const stored = await redisCommand<string>(['GET', storageKey]);
    if (!stored) {
      return NextResponse.json(
        { success: true, syncId, found: false, expired: false, envelope: null, updatedAt: null },
        { headers: { 'Cache-Control': 'private, no-store' } }
      );
    }
    const envelope = envelopeFromStoredValue(parseStoredValue(stored));
    if (!isEncryptedSyncEnvelope(envelope)) {
      return errorResponse('Stored Cloud Sync payload is invalid.', 500, 'SYNC_DATA_INVALID');
    }
    const ttlSeconds = retentionSeconds();
    if (isSyncEnvelopeExpired(envelope, ttlSeconds)) {
      return NextResponse.json(
        {
          success: true,
          syncId,
          found: false,
          expired: true,
          updatedAt: envelope.timestamp,
          envelope: null,
          expiresAt: syncEnvelopeExpiresAt(envelope, ttlSeconds),
          version: envelope.version,
        },
        { headers: { 'Cache-Control': 'private, no-store' } }
      );
    }
    return NextResponse.json(
      {
        success: true,
        syncId,
        found: true,
        expired: false,
        updatedAt: envelope.timestamp,
        envelope,
        expiresAt: syncEnvelopeExpiresAt(envelope, ttlSeconds),
        version: envelope.version,
      },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}

export async function PUT(request: Request) {
  try {
    if (!redisConfig()) {
      return errorResponse('Cloud sync storage is not configured.', 503, 'SYNC_NOT_CONFIGURED', true);
    }
    const body = await parseJsonBody<{ syncId?: unknown; envelope?: unknown; writeToken?: unknown }>(
      request,
      SYNC_MAX_REQUEST_BYTES
    );
    if (Object.keys(body).some((key) => key !== 'syncId' && key !== 'envelope' && key !== 'writeToken')) {
      throw new PublicTargetError(
        'Cloud backup accepts only a Sync ID, encrypted envelope, and backup write key.',
        400,
        'INVALID_SYNC_REQUEST'
      );
    }
    const syncId = normalizeSyncId(body.syncId);
    if (!isEncryptedSyncEnvelope(body.envelope)) {
      throw new PublicTargetError('Encrypted Cloud Sync envelope is invalid.', 400, 'INVALID_SYNC_ENVELOPE');
    }
    const suppliedWriteToken = normalizeWriteToken(body.writeToken);
    const storageKey = syncStorageKey(syncId);
    const rate = await consumeRateLimit(request, storageKey, {
      endpoint: 'sync-write',
      ipLimit: 20,
      targetLimit: 10,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const envelope = serverEnvelope(body.envelope);
    const ttlSeconds = retentionSeconds();
    let existing = await redisCommand<string>(['GET', storageKey]);
    let createdWriteToken: string | null = null;
    let created = false;

    if (!existing) {
      const candidateWriteToken = suppliedWriteToken ?? randomBytes(32).toString('base64url');
      const record = storedRecord(envelope, hashWriteToken(candidateWriteToken));
      const createResult = await redisCommand<string>([
        'SET',
        storageKey,
        JSON.stringify(record),
        'EX',
        ttlSeconds,
        'NX',
      ]);
      if (createResult === 'OK') {
        created = true;
        if (!suppliedWriteToken) createdWriteToken = candidateWriteToken;
      } else {
        existing = await redisCommand<string>(['GET', storageKey]);
      }
    }

    if (!created) {
      if (!existing) {
        throw new PublicTargetError(
          'Cloud backup changed while it was being created. Retry the request.',
          409,
          'SYNC_WRITE_CONFLICT',
          true
        );
      }
      const existingValue = parseStoredValue(existing);
      if (isEncryptedSyncEnvelope(existingValue)) {
        throw new PublicTargetError(
          'This legacy backup has no write key and cannot be replaced safely. Use a new Sync ID.',
          409,
          'SYNC_WRITE_KEY_REQUIRED'
        );
      }
      if (!isStoredSyncRecord(existingValue)) {
        throw new PublicTargetError('Stored Cloud Sync payload is invalid.', 500, 'SYNC_DATA_INVALID');
      }
      if (!suppliedWriteToken || !writeTokenMatches(existingValue.writeTokenHash, suppliedWriteToken)) {
        throw new PublicTargetError(
          'The backup write key is required to replace this Cloud Sync backup.',
          403,
          'SYNC_WRITE_UNAUTHORIZED'
        );
      }
      const replaced = await redisCommand<string>([
        'EVAL',
        REPLACE_SYNC_RECORD_SCRIPT,
        1,
        storageKey,
        existing,
        JSON.stringify(storedRecord(envelope, existingValue.writeTokenHash)),
        ttlSeconds,
      ]);
      if (replaced === 'MISSING' || replaced === 'CHANGED') {
        throw new PublicTargetError(
          'Cloud backup expired or changed before it could be updated. Retry the request.',
          409,
          'SYNC_WRITE_CONFLICT',
          true
        );
      }
      if (replaced !== 'UPDATED') {
        throw new PublicTargetError('Stored Cloud Sync payload is invalid.', 500, 'SYNC_DATA_INVALID');
      }
    }

    return NextResponse.json(
      {
        success: true,
        syncId,
        created,
        updatedAt: envelope.timestamp,
        ...(createdWriteToken ? { writeToken: createdWriteToken } : {}),
        syncedAt: envelope.timestamp,
        expiresAt: new Date(Date.parse(envelope.timestamp) + ttlSeconds * 1000).toISOString(),
        version: envelope.version,
      },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}
