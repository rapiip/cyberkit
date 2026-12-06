import { NextResponse } from 'next/server';
import { fetchWithTimeout, TIMEOUTS } from '@/lib/server/scanner';
import { redisConfig } from '@/lib/server/redis';
import { logger } from '@/lib/server/logger';

const REDIS_HEALTH_CACHE_MS = 15_000;
let cachedRedisHealth: { url: string; ok: boolean; checkedAt: number } | null = null;

async function checkRedisHealth(): Promise<boolean> {
  const config = redisConfig();
  if (!config) return false;

  const now = Date.now();
  if (cachedRedisHealth && cachedRedisHealth.url === config.url && now - cachedRedisHealth.checkedAt < REDIS_HEALTH_CACHE_MS) {
    return cachedRedisHealth.ok;
  }

  let ok = false;
  try {
    const response = await fetchWithTimeout(
      `${config.url}/get/cyberkit:health`,
      { headers: { Authorization: `Bearer ${config.token}` } },
      Math.min(TIMEOUTS.httpMs, 5_000)
    );
    ok = response.ok;
  } catch (err) {
    logger.warn('Redis health check failed', { provider: 'redis', errorCategory: 'PROVIDER_ERROR' }, err);
  }
  cachedRedisHealth = { url: config.url, ok, checkedAt: now };
  return ok;
}

export async function GET() {
  const providers = {
    redis: false,
    cloudSync: false,
    nvd: false,
    abuseIpDb: false,
    shodan: false,
    virusTotal: false,
    urlhaus: false,
    otx: false,
    greyNoise: false,
    freeApis: {
      shodanInternetDb: true,
      firstEpss: true,
      osv: true,
      cloudflareDoh: true,
      ripeStat: true,
      ianaRdap: true,
    },
  };

  try {
    const config = redisConfig();
    if (config) {
      providers.redis = await checkRedisHealth();
    }
    providers.cloudSync = Boolean(config) && providers.redis;
    providers.nvd = Boolean(process.env.NVD_API_KEY);
    providers.abuseIpDb = Boolean(process.env.ABUSEIPDB_API_KEY);
    providers.shodan = Boolean(process.env.SHODAN_API_KEY);
    providers.virusTotal = Boolean(process.env.VIRUSTOTAL_API_KEY);
    providers.urlhaus = Boolean(process.env.URLHAUS_AUTH_KEY);
    providers.otx = Boolean(process.env.OTX_API_KEY);
    providers.greyNoise = Boolean(process.env.GREYNOISE_API_KEY);

    return NextResponse.json(
      {
        status: 'ok',
        providers,
        timestamp: new Date().toISOString(),
      },
      { headers: { 'Cache-Control': 'private, no-store' } }
    );
  } catch (error) {
    logger.error('Health check failed', { errorCategory: 'SYSTEM_ERROR' }, error);
    return NextResponse.json(
      {
        status: 'degraded',
        providers,
        timestamp: new Date().toISOString(),
      },
      { status: 200, headers: { 'Cache-Control': 'private, no-store' } }
    );
  }
}
