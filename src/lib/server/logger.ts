export type LogLevel = 'info' | 'warn' | 'error';
export type ErrorCategory =
  | 'NETWORK_ERROR'
  | 'PROVIDER_ERROR'
  | 'RATE_LIMITED'
  // A target tried to send more than the outbound size cap. Worth separating so
  // operators can alert on possible resource-exhaustion attempts.
  | 'RESPONSE_TOO_LARGE'
  | 'VALIDATION_ERROR'
  | 'SYSTEM_ERROR'
  | 'SECURITY_EVENT';

export interface LogContext {
  provider?: string;
  latencyMs?: number;
  status?: number;
  timeout?: boolean;
  retryCount?: number;
  errorCategory?: ErrorCategory;
  [key: string]: unknown;
}

const SENSITIVE_KEYS = new Set([
  'ip',
  'url',
  'hostname',
  'host',
  'target',
  'token',
  'password',
  'secret',
  'apikey',
  'api_key',
  'authorization',
  'cookie',
  'set-cookie',
  'passphrase',
  'writetoken',
  'watchid',
  'deletetoken',
  'key',
]);

/**
 * Scrubs URLs, IP addresses, and common DNS/socket target tokens from error
 * messages before they leave the process so investigated targets are never
 * written to external log aggregators.
 */
function scrubErrorText(text: string): string {
  return text
    .replace(/https?:\/\/[^\s'"<>]+/gi, '[redacted-url]')
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b/g, '[redacted-ip]')
    .replace(/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/gi, (match) => (match.includes(':') && match.length >= 4 ? '[redacted-ip]' : match))
    .replace(/(getaddrinfo\s+[A-Z0-9_]+\s+)[^\s,'"]+/gi, '$1[redacted-host]');
}

function sanitizeValue(value: unknown, depth = 0): unknown {
  if (depth > 3 || value === null || value === undefined) return value;
  if (Array.isArray(value)) {
    return value.slice(0, 20).map((entry) => sanitizeValue(entry, depth + 1));
  }
  if (typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEYS.has(key.toLowerCase())) continue;
      clean[key] = sanitizeValue(entry, depth + 1);
    }
    return clean;
  }
  return value;
}

/**
 * Strips potentially sensitive inputs or targets from the context.
 */
function sanitizeContext(context?: LogContext): Record<string, unknown> {
  if (!context) return {};
  return sanitizeValue(context, 0) as Record<string, unknown>;
}

function writeLog(level: LogLevel, message: string, context?: LogContext, error?: unknown) {
  const payload: Record<string, unknown> = {
    timestamp: new Date().toISOString(),
    level,
    message,
    ...sanitizeContext(context),
  };

  if (error instanceof Error) {
    payload.errorName = error.name;
    payload.errorMessage = scrubErrorText(error.message);
    // We explicitly omit the stack trace by default to avoid leaking paths
    // or internal system structures to external log aggregators.
  } else if (error !== undefined) {
    payload.errorString = scrubErrorText(String(error));
  }

  // Use process.stdout for info/warn, process.stderr for errors
  const stream = level === 'error' ? process.stderr : process.stdout;
  stream.write(JSON.stringify(payload) + '\n');
}

export const logger = {
  info: (message: string, context?: LogContext) => writeLog('info', message, context),
  warn: (message: string, context?: LogContext, error?: unknown) => writeLog('warn', message, context, error),
  error: (message: string, context?: LogContext, error?: unknown) => writeLog('error', message, context, error),
};
