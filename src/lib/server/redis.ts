/**
 * Shared Upstash Redis REST client with bounded request timeouts.
 *
 * Centralizes all Upstash HTTP calls (cache, rate limiting, KV, Cloud Sync, and
 * health probes) so every outbound Redis call enforces an explicit timeout and
 * never hangs a Route Handler indefinitely.
 */

export const REDIS_TIMEOUT_MS = 5_000;

export interface RedisConfig {
  url: string;
  token: string;
}

export function redisConfig(): RedisConfig | null {
  const url = process.env.UPSTASH_REDIS_REST_URL?.trim();
  const token = process.env.UPSTASH_REDIS_REST_TOKEN?.trim();
  return url && token ? { url: url.replace(/\/$/, ''), token } : null;
}

export interface RedisPipelineResult<T = unknown> {
  result?: T;
  error?: string;
}

export async function redisPipeline(
  commands: unknown[][],
  timeoutMs = REDIS_TIMEOUT_MS
): Promise<RedisPipelineResult[] | null> {
  const config = redisConfig();
  if (!config) return null;

  const response = await fetch(`${config.url}/pipeline`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(commands),
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!response.ok) {
    throw new Error(`Upstash Redis returned HTTP ${response.status}`);
  }
  return (await response.json()) as RedisPipelineResult[];
}

export async function redisCommand<T>(
  command: unknown[],
  timeoutMs = REDIS_TIMEOUT_MS
): Promise<T | null> {
  const payload = await redisPipeline([command], timeoutMs);
  if (!payload) return null;
  if (payload[0]?.error) throw new Error(payload[0].error);
  return (payload[0]?.result as T | undefined) ?? null;
}
