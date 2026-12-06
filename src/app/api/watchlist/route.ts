import { NextResponse } from 'next/server';
import {
  consumeRateLimit,
  jsonError,
  parseJsonBody,
  PublicTargetError,
  rateLimitResponse,
} from '@/lib/server/scanner';
import { kvBackend } from '@/lib/server/kv';
import { loadWatchlist, saveWatchlist } from '@/lib/server/watchlist';
import { isWatchlistState, WATCH_ID_PATTERN } from '@/lib/watchlist/types';

/**
 * Watchlist sync.
 *
 * The browser owns the watchlist, but the scheduled re-audit route needs a copy
 * to test due targets while the tab is closed. The watch ID is a capability
 * token: it is sent in a header, never in the body or the URL, and the server
 * stores only its hash as the record key.
 */

const WATCHLIST_MAX_REQUEST_BYTES = 3 * 1024 * 1024;

function watchIdFrom(request: Request) {
  const id = (request.headers.get('x-watch-id') ?? '').trim();
  if (!WATCH_ID_PATTERN.test(id)) {
    throw new PublicTargetError('Watch ID is invalid.', 400, 'INVALID_WATCH_ID');
  }
  return id;
}

export async function GET(request: Request) {
  try {
    const watchId = watchIdFrom(request);
    const rate = await consumeRateLimit(request, watchId, {
      endpoint: 'watchlist-read',
      ipLimit: 60,
      targetLimit: 30,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const state = await loadWatchlist(watchId);
    return NextResponse.json(
      { success: true, state, storage: kvBackend() },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(request: Request) {
  try {
    const watchId = watchIdFrom(request);
    const body = await parseJsonBody<{ state?: unknown }>(request, WATCHLIST_MAX_REQUEST_BYTES);
    if (!isWatchlistState(body.state)) {
      throw new PublicTargetError('Watchlist payload is invalid.', 400, 'INVALID_WATCHLIST');
    }
    const rate = await consumeRateLimit(request, watchId, {
      endpoint: 'watchlist-write',
      ipLimit: 40,
      targetLimit: 20,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const saved = await saveWatchlist(watchId, body.state);
    return NextResponse.json(
      { success: true, updatedAt: saved.updatedAt, targets: saved.targets.length },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    return jsonError(error);
  }
}
