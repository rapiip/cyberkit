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

const FORBIDDEN_DIRECTIVE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ url?: unknown }>(request);
    if (typeof body.url !== 'string' || !body.url.trim()) {
      return errorResponse('Invalid URL provided', 400, 'INVALID_URL');
    }

    const targetUrl = normalizeTargetUrl(body.url);
    const rate = await consumeRateLimit(request, targetUrl.hostname, {
      endpoint: 'security-txt',
      ipLimit: 40,
      targetLimit: 12,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    await resolveAndBlockPrivateIp(targetUrl.hostname);

    const base = `${targetUrl.protocol}//${targetUrl.host}`;
    const paths = [
      new URL('/.well-known/security.txt', base),
      new URL('/security.txt', base),
    ];

    let foundContent = '';
    let foundPath = '';

    for (const path of paths) {
      try {
        const response = await fetchPublicHttp(
          path,
          {
            headers: {
              'User-Agent': 'CyberKitSecurityTxtChecker/1.0',
            },
            maxResponseBytes: 50_000,
          },
          TIMEOUTS.httpMs
        );
        if (response.status === 200) {
          let text: string;
          try {
            text = await readTextResponse(response, { limitBytes: 50_000 });
          } catch (error) {
            if (error instanceof Error && 'code' in error && error.code === 'RESPONSE_TOO_LARGE') continue;
            throw error;
          }
          if (text.toLowerCase().includes('contact:')) {
            foundContent = text;
            foundPath = path.toString();
            break;
          }
        }
      } catch {
        // Try the next standards-compliant path.
      }
    }

    if (!foundContent) {
      return NextResponse.json({
        success: true,
        found: false,
        message: 'No security.txt file discovered at standard paths',
      });
    }

    const directiveMap = new Map<string, string[]>();
    foundContent.split('\n').forEach((line) => {
      const match = line.match(/^([A-Za-z0-9_-]+):\s*(.+)$/);
      if (!match) return;
      const key = match[1].toLowerCase();
      if (FORBIDDEN_DIRECTIVE_KEYS.has(key)) return;
      const value = match[2].trim();
      const existing = directiveMap.get(key) ?? [];
      existing.push(value);
      directiveMap.set(key, existing);
    });

    const directives = Object.fromEntries(directiveMap.entries());
    const expiresRaw = directives.expires?.[0];
    const expiresMs = expiresRaw ? Date.parse(expiresRaw) : Number.NaN;
    const expired = !Number.isNaN(expiresMs) && expiresMs < Date.now();

    return NextResponse.json({
      success: true,
      found: true,
      path: foundPath,
      content: foundContent.slice(0, 50000),
      directives,
      expired,
    });
  } catch (error) {
    return jsonError(error);
  }
}
