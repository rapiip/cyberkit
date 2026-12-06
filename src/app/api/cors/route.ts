import { NextResponse } from 'next/server';
import {
  consumeRateLimit,
  errorResponse,
  fetchPublicHttp,
  jsonError,
  normalizeTargetUrl,
  parseJsonBody,
  rateLimitResponse,
  resolveAndBlockPrivateIp,
  TIMEOUTS,
} from '@/lib/server/scanner';

interface CorsProbeResult {
  originTested: string;
  status?: number;
  allowOrigin?: string | null;
  allowCredentials?: boolean;
  allowMethods?: string | null;
  allowHeaders?: string | null;
  exposeHeaders?: string | null;
  vary?: string | null;
  note?: string;
  error?: string;
}

async function checkOrigin(targetUrl: URL, origin: string): Promise<CorsProbeResult> {
  try {
    const response = await fetchPublicHttp(
      targetUrl,
      {
        method: 'OPTIONS',
        headers: {
          Origin: origin,
          'Access-Control-Request-Method': 'GET',
          'Access-Control-Request-Headers': 'content-type',
          'User-Agent': 'CyberKitCORSAnalyzer/1.0',
        },
      },
      TIMEOUTS.httpMs
    );

    if (response.status !== 405 && response.status !== 501) {
      return {
        originTested: origin,
        status: response.status,
        allowOrigin: response.headers.get('access-control-allow-origin'),
        allowCredentials: response.headers.get('access-control-allow-credentials') === 'true',
        allowMethods: response.headers.get('access-control-allow-methods'),
        allowHeaders: response.headers.get('access-control-allow-headers'),
        exposeHeaders: response.headers.get('access-control-expose-headers'),
        vary: response.headers.get('vary'),
      };
    }
  } catch {
    // Fall back to GET below.
  }

  try {
    const response = await fetchPublicHttp(
      targetUrl,
      {
        method: 'GET',
        headers: {
          Origin: origin,
          'User-Agent': 'CyberKitCORSAnalyzer/1.0',
        },
      },
      TIMEOUTS.httpMs
    );

    return {
      originTested: origin,
      status: response.status,
      allowOrigin: response.headers.get('access-control-allow-origin'),
      allowCredentials: response.headers.get('access-control-allow-credentials') === 'true',
      allowMethods: null,
      allowHeaders: null,
      exposeHeaders: null,
      vary: response.headers.get('vary'),
      note: 'OPTIONS preflight unavailable, fell back to GET request',
    };
  } catch {
    return { originTested: origin, error: 'Host connection failed' };
  }
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{ url?: unknown }>(request);
    if (typeof body.url !== 'string' || !body.url.trim()) {
      return errorResponse('Invalid URL provided', 400, 'INVALID_URL');
    }

    const targetUrl = normalizeTargetUrl(body.url);
    const rate = await consumeRateLimit(request, targetUrl.hostname, {
      endpoint: 'cors',
      ipLimit: 30,
      targetLimit: 10,
      windowMs: 60_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    await resolveAndBlockPrivateIp(targetUrl.hostname);

    const [maliciousOriginResult, nullOriginResult] = await Promise.all([
      checkOrigin(targetUrl, 'https://evil.example.com'),
      checkOrigin(targetUrl, 'null'),
    ]);

    const findings: string[] = [];
    type CorsSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
    const severityRank: Record<CorsSeverity, number> = {
      info: 0,
      low: 1,
      medium: 2,
      high: 3,
      critical: 4,
    };
    let vulnerabilityLevel: CorsSeverity = 'info';
    const raiseSeverity = (next: CorsSeverity) => {
      if (severityRank[next] > severityRank[vulnerabilityLevel]) {
        vulnerabilityLevel = next;
      }
    };

    if (maliciousOriginResult.allowOrigin === 'https://evil.example.com') {
      findings.push(
        `Vulnerability: CORS policy reflects arbitrary untrusted origin (${maliciousOriginResult.allowOrigin}).`
      );
      raiseSeverity('high');
      if (maliciousOriginResult.allowCredentials) {
        findings.push(
          'CRITICAL VULNERABILITY: Arbitrary CORS origin reflection is combined with Access-Control-Allow-Credentials: true.'
        );
        raiseSeverity('critical');
      }
    } else if (maliciousOriginResult.allowOrigin === '*') {
      findings.push('CORS policy sets Access-Control-Allow-Origin to wildcard (*).');
      raiseSeverity('medium');
      if (maliciousOriginResult.allowCredentials) {
        findings.push(
          'Misconfiguration: wildcard Access-Control-Allow-Origin (*) is combined with Access-Control-Allow-Credentials: true (browsers block credentialed wildcard reads, but this indicates a fragile configuration).'
        );
      }
    }

    if (nullOriginResult.allowOrigin === 'null') {
      findings.push('Vulnerability: CORS policy trusts the null origin (exploitable from sandboxed iframes).');
      if (nullOriginResult.allowCredentials) {
        findings.push('CRITICAL VULNERABILITY: null origin is allowed with Access-Control-Allow-Credentials: true.');
        raiseSeverity('critical');
      } else {
        raiseSeverity('high');
      }
    } else if (nullOriginResult.allowOrigin === '*' && maliciousOriginResult.allowOrigin !== '*') {
      findings.push('CORS policy sets Access-Control-Allow-Origin to wildcard (*).');
      raiseSeverity('medium');
    }

    if (findings.length === 0) {
      findings.push('CORS policy is secure. Requests from untrusted origins are blocked or restricted.');
    }

    return NextResponse.json({
      success: true,
      url: targetUrl.toString(),
      maliciousOriginTest: maliciousOriginResult,
      nullOriginTest: nullOriginResult,
      // Kept for backwards compatibility with existing API consumers.
      wildcardTest: nullOriginResult,
      findings,
      vulnerabilityLevel,
    });
  } catch (error) {
    return jsonError(error);
  }
}
