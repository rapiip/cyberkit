import { NextResponse } from 'next/server';
import {
  cachedJson,
  consumeRateLimit,
  errorResponse,
  envHeader,
  fetchWithRetry,
  fetchWithTimeout,
  jsonError,
  parseJsonBody,
  PublicTargetError,
  readJsonResponse,
  rateLimitResponse,
  TIMEOUTS,
} from '@/lib/server/scanner';

interface NvdMetric {
  cvssData?: {
    baseScore?: number;
    baseSeverity?: string;
    vectorString?: string;
  };
}

interface NvdVulnerability {
  cve: {
    id: string;
    published?: string;
    lastModified?: string;
    vulnStatus?: string;
    descriptions?: { lang: string; value: string }[];
    metrics?: {
      cvssMetricV40?: NvdMetric[];
      cvssMetricV31?: NvdMetric[];
      cvssMetricV30?: NvdMetric[];
      cvssMetricV2?: NvdMetric[];
    };
    weaknesses?: { description?: { lang: string; value: string }[] }[];
    references?: { url: string; source?: string }[];
  };
}

interface NvdResponse {
  totalResults: number;
  startIndex?: number;
  resultsPerPage?: number;
  vulnerabilities?: NvdVulnerability[];
}

interface CisaKevItem {
  cveID: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
}

interface CisaKevResponse {
  title?: string;
  catalogVersion?: string;
  dateReleased?: string;
  count?: number;
  vulnerabilities?: CisaKevItem[];
}

interface CompactKevCatalog {
  title?: string;
  catalogVersion?: string;
  dateReleased?: string;
  count?: number;
  byId: Record<string, CisaKevItem>;
}

interface EpssItem {
  cve: string;
  epss: string;
  percentile: string;
  date?: string;
}

interface EpssResponse {
  data?: EpssItem[];
}

interface OsvResponse {
  id?: string;
  summary?: string;
  affected?: Array<{
    package?: { ecosystem?: string; name?: string };
    ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
  }>;
}

const severities = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
type Severity = (typeof severities)[number];

function pickCvss(cve: NvdVulnerability['cve']) {
  const metrics = cve.metrics;
  return (
    metrics?.cvssMetricV40?.[0] ||
    metrics?.cvssMetricV31?.[0] ||
    metrics?.cvssMetricV30?.[0] ||
    metrics?.cvssMetricV2?.[0] ||
    null
  );
}

function matchesSeverityFilter(cve: NvdVulnerability['cve'], filter: Severity) {
  const metrics = [
    cve.metrics?.cvssMetricV40?.[0],
    cve.metrics?.cvssMetricV31?.[0],
    cve.metrics?.cvssMetricV30?.[0],
    cve.metrics?.cvssMetricV2?.[0],
  ];
  return metrics.some((metric) => metric?.cvssData?.baseSeverity?.toUpperCase() === filter);
}

/**
 * Fetches CISA KEV and compacts it before caching so the serialized payload
 * stays well under Upstash Redis free tier's 1 MB request ceiling.
 */
async function getKevCatalog(): Promise<CompactKevCatalog> {
  return cachedJson('cisa:kev:compact:v1', 6 * 60 * 60_000, async () => {
    const response = await fetchWithTimeout(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } },
      TIMEOUTS.cveKevMs
    );
    if (!response.ok) throw new Error(`CISA KEV feed returned HTTP ${response.status}`);
    const full = await readJsonResponse<CisaKevResponse>(response, { limitBytes: 20 * 1024 * 1024 });
    const byId: Record<string, CisaKevItem> = {};
    for (const item of full.vulnerabilities || []) {
      if (!item?.cveID) continue;
      byId[item.cveID.toUpperCase()] = {
        cveID: item.cveID,
        vendorProject: item.vendorProject,
        product: item.product,
        dateAdded: item.dateAdded,
        dueDate: item.dueDate,
        requiredAction: item.requiredAction,
        knownRansomwareCampaignUse: item.knownRansomwareCampaignUse,
      };
    }
    return {
      title: full.title,
      catalogVersion: full.catalogVersion,
      dateReleased: full.dateReleased,
      count: full.count ?? Object.keys(byId).length,
      byId,
    };
  });
}

async function getNvd(url: URL) {
  return cachedJson(`nvd:${url.searchParams.toString()}`, 10 * 60_000, async () => {
    let response: Response;
    try {
      response = await fetchWithRetry(
        url,
        {
          headers: {
            Accept: 'application/json',
            'User-Agent': 'CyberKit/1.0',
            ...envHeader('NVD_API_KEY', 'apiKey'),
          },
        },
        TIMEOUTS.cveKevMs
      );
    } catch {
      throw new PublicTargetError(
        'NVD CVE API could not be reached. Please try again shortly.',
        503,
        'NVD_UNAVAILABLE',
        true
      );
    }
    if (response.status === 429 || response.status === 403) {
      throw new PublicTargetError(
        'NVD CVE API rate limit reached. Configure NVD_API_KEY for a 10x quota upgrade or retry shortly.',
        503,
        'NVD_RATE_LIMITED',
        true
      );
    }
    if (!response.ok) {
      throw new PublicTargetError(
        `NVD CVE API returned HTTP ${response.status}.`,
        502,
        'NVD_UPSTREAM_ERROR',
        response.status >= 500
      );
    }
    return await readJsonResponse<NvdResponse>(response, { limitBytes: 5 * 1024 * 1024 });
  });
}

/**
 * Free, zero-key FIRST EPSS lookup for 30-day exploitation probability scores.
 */
async function getEpssScores(cveIds: string[]): Promise<Map<string, { score: number; percentile: number; date: string | null }>> {
  const map = new Map<string, { score: number; percentile: number; date: string | null }>();
  const validIds = cveIds.filter((id) => /^CVE-\d{4}-\d{4,}$/i.test(id)).slice(0, 50);
  if (validIds.length === 0) return map;
  const cacheKey = `free:epss:${[...validIds].sort().join(',')}`;
  const data = await cachedJson(cacheKey, 6 * 60 * 60_000, async () => {
    const response = await fetchWithTimeout(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(validIds.join(','))}`,
      { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } },
      5_000
    );
    if (!response.ok) throw new Error(`EPSS returned HTTP ${response.status}`);
    return await readJsonResponse<EpssResponse>(response);
  }).catch(() => null);

  for (const row of data?.data ?? []) {
    const score = Number(row.epss);
    const percentile = Number(row.percentile);
    if (Number.isFinite(score) && Number.isFinite(percentile)) {
      map.set(row.cve.toUpperCase(), { score, percentile, date: row.date ?? null });
    }
  }
  return map;
}

/**
 * Free, zero-key OSV.dev lookup for affected open-source packages (direct CVE ID lookups).
 */
async function getOsvAffected(cveId: string) {
  const data = await cachedJson(`free:osv:${cveId}`, 6 * 60 * 60_000, async () => {
    const response = await fetchWithTimeout(
      `https://api.osv.dev/v1/vulns/${encodeURIComponent(cveId)}`,
      { headers: { Accept: 'application/json', 'User-Agent': 'CyberKit/1.0' } },
      5_000
    );
    if (!response.ok) throw new Error(`OSV returned HTTP ${response.status}`);
    return await readJsonResponse<OsvResponse>(response);
  }).catch(() => null);

  if (!data?.affected?.length) return [];
  return data.affected
    .map((entry) => ({
      ecosystem: entry.package?.ecosystem ?? 'Unknown',
      package: entry.package?.name ?? 'Unknown',
      fixedVersions: (entry.ranges ?? [])
        .flatMap((range) => range.events ?? [])
        .map((event) => event.fixed)
        .filter((version): version is string => Boolean(version)),
    }))
    .slice(0, 15);
}

export async function POST(request: Request) {
  try {
    const body = await parseJsonBody<{
      query?: unknown;
      startIndex?: unknown;
      resultsPerPage?: unknown;
      severity?: unknown;
      kevOnly?: unknown;
      ransomwareOnly?: unknown;
    }>(request);
    const query = typeof body.query === 'string' ? body.query.trim() : '';

    if (!query || query.length > 120) {
      return errorResponse('Invalid CVE ID or keyword provided', 400, 'INVALID_CVE_QUERY');
    }

    const rate = await consumeRateLimit(request, query.toLowerCase(), {
      endpoint: 'cve',
      ipLimit: 25,
      targetLimit: 5,
      windowMs: 60_000,
      cooldownMs: 8_000,
    });
    if (rate.limited) return rateLimitResponse(rate.retryAfter);

    const startIndex = Math.max(0, Math.min(Number(body.startIndex) || 0, 2000));
    const resultsPerPage = Math.max(1, Math.min(Number(body.resultsPerPage) || 10, 50));
    const severity = typeof body.severity === 'string' ? body.severity.toUpperCase() : '';
    const severityFilter = severities.includes(severity as Severity) ? (severity as Severity) : '';

    const nvdUrl = new URL('https://services.nvd.nist.gov/rest/json/cves/2.0');
    const cveIdMatch = query.match(/^CVE-\d{4}-\d{4,}$/i);
    if (cveIdMatch) {
      nvdUrl.searchParams.set('cveId', cveIdMatch[0].toUpperCase());
    } else {
      nvdUrl.searchParams.set('keywordSearch', query);
      nvdUrl.searchParams.set('resultsPerPage', String(resultsPerPage));
      nvdUrl.searchParams.set('startIndex', String(startIndex));
      nvdUrl.searchParams.set('noRejected', '');
      if (severityFilter) nvdUrl.searchParams.set('cvssV3Severity', severityFilter);
      if (body.kevOnly) nvdUrl.searchParams.set('hasKev', '');
    }

    const [nvdResult, kevResult] = await Promise.allSettled([getNvd(nvdUrl), getKevCatalog()]);
    if (nvdResult.status === 'rejected') throw nvdResult.reason;
    const nvd = nvdResult.value;
    const kev = kevResult.status === 'fulfilled' ? kevResult.value : null;

    const rawIds = (nvd.vulnerabilities || []).map((entry) => entry.cve.id);
    const [epssMap, osvAffected] = await Promise.all([
      getEpssScores(rawIds),
      cveIdMatch ? getOsvAffected(cveIdMatch[0].toUpperCase()) : Promise.resolve([]),
    ]);

    const vulnerabilities = (nvd.vulnerabilities || [])
      .map((entry) => {
        const cve = entry.cve;
        const metric = pickCvss(cve);
        const cisaKev = kev?.byId[cve.id.toUpperCase()] || null;
        const epss = epssMap.get(cve.id.toUpperCase()) || null;
        const description =
          cve.descriptions?.find((item) => item.lang === 'en')?.value ||
          cve.descriptions?.[0]?.value ||
          '';
        const weaknesses =
          cve.weaknesses
            ?.flatMap((weakness) => weakness.description || [])
            .filter((item) => item.lang === 'en')
            .map((item) => item.value) || [];

        return {
          id: cve.id,
          description,
          published: cve.published,
          lastModified: cve.lastModified,
          status: cve.vulnStatus,
          cvss: metric?.cvssData || null,
          epss,
          osvPackages: cveIdMatch ? osvAffected : undefined,
          weaknesses,
          references: (cve.references || []).slice(0, 10),
          cisaKev,
          matchesSeverity: !severityFilter || matchesSeverityFilter(cve, severityFilter),
        };
      })
      .filter((item) => item.matchesSeverity)
      .filter((item) => !body.kevOnly || item.cisaKev)
      .filter((item) => !body.ransomwareOnly || item.cisaKev?.knownRansomwareCampaignUse === 'Known')
      .map((item) => {
        const clean = { ...item } as Omit<typeof item, 'matchesSeverity'> & { matchesSeverity?: boolean };
        delete clean.matchesSeverity;
        return clean;
      });

    return NextResponse.json({
      success: true,
      provider: 'NVD CVE API + CISA KEV + FIRST EPSS',
      totalResults: nvd.totalResults,
      results: vulnerabilities,
      cisaKev: kev
        ? { title: kev.title, catalogVersion: kev.catalogVersion, dateReleased: kev.dateReleased, count: kev.count }
        : null,
      providerStatus: {
        nvd: 'available',
        cisaKev: kev ? 'available' : 'unavailable',
        epss: epssMap.size > 0 ? 'available' : 'unavailable',
      },
      startIndex,
      resultsPerPage,
      matchedResults: vulnerabilities.length,
      nextStartIndex: startIndex + resultsPerPage < nvd.totalResults ? startIndex + resultsPerPage : null,
      kevCatalogAvailable: Boolean(kev),
      filters: {
        severity: severityFilter || null,
        kevOnly: Boolean(body.kevOnly),
        ransomwareOnly: Boolean(body.ransomwareOnly),
      },
      kevCatalog: kev
        ? {
            title: kev.title,
            catalogVersion: kev.catalogVersion,
            dateReleased: kev.dateReleased,
            count: kev.count,
          }
        : null,
      vulnerabilities,
    });
  } catch (error) {
    return jsonError(error);
  }
}
