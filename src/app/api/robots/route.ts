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

const ROBOTS_LIMIT_BYTES = 100_000;

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ url?: unknown }>(request);
    if (typeof body.url !== 'string' || !body.url.trim()) {
      return errorResponse('Invalid URL provided', 400, 'INVALID_URL');
    }

    const targetUrl = normalizeTargetUrl(body.url);
    const rate = await consumeRateLimit(request, targetUrl.hostname, {
      endpoint: 'robots',
      ipLimit: 40,
      targetLimit: 12,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    await resolveAndBlockPrivateIp(targetUrl.hostname);

    const robotsUrl = new URL('/robots.txt', `${targetUrl.protocol}//${targetUrl.host}`);
    let response: Response;
    try {
      response = await fetchPublicHttp(
        robotsUrl,
        {
          headers: {
            'User-Agent': 'CyberKitRobotsTxtViewer/1.0',
          },
          maxResponseBytes: ROBOTS_LIMIT_BYTES,
        },
        TIMEOUTS.httpMs
      );
    } catch (error) {
      if (error instanceof Error && 'code' in error && error.code === 'RESPONSE_TOO_LARGE') {
        return NextResponse.json({
          success: true,
          found: true,
          content: `robots.txt exceeds the ${ROBOTS_LIMIT_BYTES}-byte response limit.`,
          status: 200,
        });
      }
      throw error;
    }

    if (response.status === 404) {
      return NextResponse.json({
        success: true,
        found: false,
        content: 'No robots.txt found (HTTP 404 Not Found)',
        status: response.status,
      });
    }

    if (!response.ok) {
      return NextResponse.json({
        success: true,
        found: false,
        content: `Target returned HTTP ${response.status} for /robots.txt`,
        status: response.status,
      });
    }

    let content = '';
    try {
      content = await readTextResponse(response, { limitBytes: ROBOTS_LIMIT_BYTES });
    } catch (error) {
      if (!(error instanceof Error) || !('code' in error) || error.code !== 'RESPONSE_TOO_LARGE') throw error;
      content = `robots.txt exceeds the ${ROBOTS_LIMIT_BYTES}-byte response limit.`;
    }
    return NextResponse.json({
      success: true,
      found: true,
      content,
      status: response.status,
    });
  } catch (error) {
    return jsonError(error);
  }
}
