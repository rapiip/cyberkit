import { NextResponse } from 'next/server';
import {
  consumeRateLimit,
  errorResponse,
  jsonError,
  normalizeTargetUrl,
  parseJsonBody,
  rateLimitResponse,
} from '@/lib/server/scanner';
import { runWebsiteAudit } from '@/lib/server/audit/run';

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ url?: unknown; baseline?: unknown; scanDepth?: unknown }>(request);
    if (typeof body.url !== 'string' || !body.url.trim()) {
      return errorResponse('Invalid URL provided', 400, 'INVALID_URL');
    }

    const targetUrl = normalizeTargetUrl(body.url);
    const hostname = targetUrl.hostname.replace(/^\[|\]$/g, '');
    const rate = await consumeRateLimit(request, hostname, {
      endpoint: 'audit',
      ipLimit: 20,
      targetLimit: 4,
      windowMs: 60_000,
      cooldownMs: 10_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const payload = await runWebsiteAudit({
      url: body.url,
      baseline: body.baseline,
      scanDepth: typeof body.scanDepth === 'string' ? body.scanDepth : undefined,
    });
    return NextResponse.json(payload);
  } catch (error) {
    return jsonError(error);
  }
}
