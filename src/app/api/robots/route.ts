import { NextResponse } from 'next/server';
import {
  consumeRateLimit,
  errorResponse,
  fetchPublicHttp,
  jsonError,
  normalizeTargetUrl,
  parseJsonBody,
  readTextResponse,
  rateLimitResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ url?: unknown }>(request);
    if (typeof body.url !== 'string' || !body.url.trim()) {
      return errorResponse('Invalid URL provided', 400, 'INVALID_URL');
    }

    const targetUrl = normalizeTargetUrl(body.url);
    await resolveAndBlockPrivateIp(targetUrl.hostname);

    const rate = await consumeRateLimit(request, targetUrl.hostname, {
      endpoint: 'robots',
      ipLimit: 40,
      targetLimit: 12,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const robotsUrl = new URL('/robots.txt', `${targetUrl.protocol}//${targetUrl.host}`);
    const response = await fetchPublicHttp(
      robotsUrl,
      {
        headers: {
          'User-Agent': 'CyberKitRobotsTxtViewer/1.0',
        },
      },
      TIMEOUTS.httpMs
    );

    if (response.status === 404) {
      return NextResponse.json({
        success: true,
        found: false,
        content: 'No robots.txt found (HTTP 404 Not Found)',
        status: response.status,
      });
    }

    let content = '';
    try {
      content = await readTextResponse(response, { limitBytes: 100_000 });
    } catch (error) {
      if (!(error instanceof Error) || !('code' in error) || error.code !== 'RESPONSE_TOO_LARGE') throw error;
      content = 'robots.txt exceeds the 100000-byte response limit.';
    }
    return NextResponse.json({
      success: true,
      found: response.ok,
      content,
      status: response.status,
    });
  } catch (error) {
    return jsonError(error);
  }
}
