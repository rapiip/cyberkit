import type { Finding } from '@/lib/tools/types';

type Severity = Finding['severity'];
type Confidence = Finding['confidence'];

/**
 * Parses a single CSP policy using CSP3 first-directive-wins semantics.
 *
 * When Fetch combines multiple `Content-Security-Policy` headers with `, `,
 * callers can split policies via `parseCspPolicies()`.
 */
export function parseCsp(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of policy.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (!tokens.length) continue;
    const [name, ...values] = tokens;
    const key = name.toLowerCase();
    // CSP3 spec: duplicate directive names are ignored after the first occurrence.
    if (!directives.has(key)) {
      directives.set(key, values);
    }
  }
  return directives;
}

export function parseCspPolicies(headerValue: string): Map<string, string[]>[] {
  return headerValue
    .split(',')
    .map((segment) => segment.trim())
    .filter(Boolean)
    .map((segment) => parseCsp(segment));
}

function hasNonceOrHashOrStrictDynamic(sources: string[]): boolean {
  return sources.some(
    (source) =>
      /^'(?:nonce-[A-Za-z0-9+/=_-]+|sha(?:256|384|512)-[A-Za-z0-9+/=_-]+|strict-dynamic)'$/i.test(source)
  );
}

/**
 * Evaluates the actual strength of one or more CSP headers.
 *
 * Respects CSP2/CSP3 semantics: `'unsafe-inline'` in `script-src` is ignored by
 * modern browsers when paired with a nonce, hash, or `'strict-dynamic'`, and
 * `object-src` falls back to `default-src` (not `script-src`).
 */
export function cspWeaknesses(policy: string) {
  const policies = parseCspPolicies(policy);
  const directives = policies[0] ?? new Map<string, string[]>();
  const weaknesses: { id: string; message: string; severity: Severity; confidence: Confidence }[] = [];

  const defaultSrc = directives.get('default-src') ?? [];
  const script = directives.get('script-src') ?? defaultSrc;
  const objectSrc = directives.get('object-src') ?? [];

  const anyHasDefaultOrScript = policies.some((p) => p.has('default-src') || p.has('script-src'));
  if (!anyHasDefaultOrScript) {
    weaknesses.push({
      id: 'csp-no-default-src',
      message: 'CSP defines neither default-src nor script-src.',
      severity: 'high',
      confidence: 'high',
    });
  }

  const effectiveInlineAllowed =
    script.includes("'unsafe-inline'") && !hasNonceOrHashOrStrictDynamic(script);
  if (effectiveInlineAllowed) {
    weaknesses.push({
      id: 'csp-unsafe-inline',
      message: "script-src allows 'unsafe-inline', so injected inline scripts can execute.",
      severity: 'high',
      confidence: 'high',
    });
  }
  if (script.includes("'unsafe-eval'")) {
    weaknesses.push({
      id: 'csp-unsafe-eval',
      message: "script-src allows 'unsafe-eval', so string-to-code evaluation is permitted.",
      severity: 'medium',
      confidence: 'high',
    });
  }
  if (
    script.includes('*') ||
    script.includes('http:') ||
    script.includes('https:') ||
    script.includes('data:') ||
    script.includes('blob:')
  ) {
    weaknesses.push({
      id: 'csp-broad-script-sources',
      message: `script-src allows broad sources: ${script.join(' ')}.`,
      severity: 'medium',
      confidence: 'high',
    });
  }
  if (directives.has('object-src') && objectSrc.length === 0) {
    weaknesses.push({
      id: 'csp-empty-object-src',
      message: 'object-src is declared with no values.',
      severity: 'low',
      confidence: 'medium',
    });
  }
  if (!directives.has('object-src') && !defaultSrc.includes("'none'")) {
    weaknesses.push({
      id: 'csp-object-src-missing',
      message: "object-src is not restricted to 'none'.",
      severity: 'low',
      confidence: 'medium',
    });
  }
  if (!policies.some((p) => p.has('base-uri'))) {
    weaknesses.push({
      id: 'csp-base-uri-missing',
      message: 'base-uri is not restricted, so injected <base> tags can rewrite relative URLs.',
      severity: 'low',
      confidence: 'medium',
    });
  }
  const hasEffectiveFrameAncestors = policies.some((p) => {
    const fa = p.get('frame-ancestors');
    return Boolean(fa && fa.length > 0 && !fa.includes('*'));
  });
  if (!hasEffectiveFrameAncestors) {
    weaknesses.push({
      id: 'csp-frame-ancestors-missing',
      message: 'frame-ancestors is not set to a restrictive origin list, so framing protection depends on X-Frame-Options alone.',
      severity: 'low',
      confidence: 'medium',
    });
  }

  return weaknesses;
}

export function hasEffectiveClickjackingProtection(headers: Record<string, string>): boolean {
  const xfo = (headers['x-frame-options'] || '').trim().toUpperCase();
  const validXfo = xfo === 'DENY' || xfo === 'SAMEORIGIN';
  if (validXfo) return true;

  const csp = headers['content-security-policy'] || '';
  if (!csp) return false;
  return parseCspPolicies(csp).some((directives) => {
    const fa = directives.get('frame-ancestors');
    return Boolean(fa && fa.length > 0 && !fa.includes('*'));
  });
}

export function hasValidNosniff(headers: Record<string, string>): boolean {
  const value = (headers['x-content-type-options'] || '').trim().toLowerCase();
  return value === 'nosniff';
}

export function hstsQuality(value: string) {
  const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(value);
  const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
  return {
    maxAge,
    includeSubDomains: /includeSubDomains/i.test(value),
    preload: /preload/i.test(value),
    shortMaxAge: maxAge > 0 && maxAge < 15_552_000,
    zeroMaxAge: maxAge === 0,
  };
}

export function cookieFlags(cookie: string) {
  return {
    secure: /;\s*secure\b/i.test(cookie),
    httpOnly: /;\s*httponly\b/i.test(cookie),
    sameSite: /;\s*samesite=(strict|lax|none)\b/i.exec(cookie)?.[1]?.toLowerCase() ?? null,
  };
}

/**
 * Redacts the cookie value while keeping the cookie name and security attributes
 * so audit outputs never expose session tokens or authentication cookies.
 */
export function redactSetCookie(cookie: string): string {
  const [nameValue, ...attributes] = cookie.split(';');
  const eqIndex = nameValue.indexOf('=');
  const safeHead = eqIndex > 0 ? `${nameValue.slice(0, eqIndex).trim()}=<redacted>` : nameValue.trim();
  return attributes.length > 0 ? `${safeHead}; ${attributes.map((attr) => attr.trim()).join('; ')}` : safeHead;
}
