import { AirGapBlockedError } from '@/src/lib/network-guard';
import { resilientFetch } from '@/src/lib/http-resilience';
import type { CorrelatedFinding, NetworkMode } from '@/src/types/vulnlens';

export interface EpssScoreRecord {
  readonly cve: string;
  readonly epssScore: number; // 0.0 - 1.0
  readonly epssPercentile: number; // 0 - 100
}

export interface EpssEnrichmentResult {
  readonly findings: CorrelatedFinding[];
  readonly hydratedCount: number;
  readonly totalCvesQueried: number;
  readonly usedLiveApi: boolean;
}

const EPSS_BATCH_SIZE = 50;
const EPSS_MEMORY_CACHE = new Map<string, EpssScoreRecord>();

export function clearEpssMemoryCache(): void {
  EPSS_MEMORY_CACHE.clear();
}

/**
 * Queries FIRST.org EPSS v1 API in safe batches for a set of CVE IDs.
 * Strictly honors AIR_GAPPED mode (0 bytes egress) and caller AbortSignal.
 */
export async function fetchLiveEpssScores(
  cveIds: string[],
  mode: NetworkMode,
  signal?: AbortSignal
): Promise<Map<string, EpssScoreRecord>> {
  const result = new Map<string, EpssScoreRecord>();
  const uniqueCves = Array.from(
    new Set(
      cveIds
        .map((id) => id.trim().toUpperCase())
        .filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))
    )
  );

  if (uniqueCves.length === 0) return result;

  const missing: string[] = [];
  for (const cve of uniqueCves) {
    const cached = EPSS_MEMORY_CACHE.get(cve);
    if (cached) {
      result.set(cve, cached);
    } else {
      missing.push(cve);
    }
  }

  if (mode === 'AIR_GAPPED' || missing.length === 0) {
    return result;
  }

  for (let i = 0; i < missing.length; i += EPSS_BATCH_SIZE) {
    if (signal?.aborted) break;
    const batch = missing.slice(i, i + EPSS_BATCH_SIZE);
    try {
      const res = await resilientFetch(
        `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(batch.join(','))}`,
        { method: 'GET', headers: { Accept: 'application/json' }, signal }
      );
      if (!res.ok) continue;
      const payload = (await res.json()) as {
        data?: Array<{ cve?: string; epss?: string; percentile?: string }>;
      };
      for (const row of payload.data || []) {
        const cve = row.cve?.trim().toUpperCase();
        const epss = Number(row.epss);
        const pct = Number(row.percentile);
        if (cve && Number.isFinite(epss) && Number.isFinite(pct)) {
          const rec: EpssScoreRecord = {
            cve,
            epssScore: Number(epss.toFixed(4)),
            epssPercentile: Number((pct * 100).toFixed(1)),
          };
          EPSS_MEMORY_CACHE.set(cve, rec);
          result.set(cve, rec);
        }
      }
    } catch (err) {
      if (err instanceof AirGapBlockedError || signal?.aborted) {
        break;
      }
      // Best-effort enrichment: keep estimated fallback on transient FIRST.org failure
    }
  }

  return result;
}

/**
 * Enriches correlated repository findings with live FIRST.org EPSS probabilities.
 * Preserves transparent provenance (`FIRST_LIVE` vs `ESTIMATED`).
 */
export async function hydrateFindingsWithLiveEpss(
  findings: CorrelatedFinding[],
  mode: NetworkMode,
  signal?: AbortSignal
): Promise<EpssEnrichmentResult> {
  if (findings.length === 0) {
    return { findings, hydratedCount: 0, totalCvesQueried: 0, usedLiveApi: false };
  }

  const candidateCves: string[] = [];
  for (const f of findings) {
    if (/^CVE-\d{4}-\d{4,}$/i.test(f.cveId)) {
      candidateCves.push(f.cveId.toUpperCase());
    }
    for (const al of f.aliases || []) {
      if (/^CVE-\d{4}-\d{4,}$/i.test(al)) {
        candidateCves.push(al.toUpperCase());
      }
    }
  }

  const uniqueCount = new Set(candidateCves).size;
  if (uniqueCount === 0 || mode === 'AIR_GAPPED') {
    return {
      findings: findings.map((f) => ({
        ...f,
        epssSource: f.epssSource ?? 'ESTIMATED',
      })),
      hydratedCount: 0,
      totalCvesQueried: uniqueCount,
      usedLiveApi: false,
    };
  }

  const scoreMap = await fetchLiveEpssScores(candidateCves, mode, signal);
  let hydratedCount = 0;

  const enriched = findings.map((f) => {
    const lookupIds = [f.cveId, ...(f.aliases || [])].map((s) => s.toUpperCase());
    const live = lookupIds.map((id) => scoreMap.get(id)).find(Boolean);
    if (live) {
      hydratedCount += 1;
      return {
        ...f,
        epssScore: live.epssScore,
        epssPercentile: live.epssPercentile,
        epssSource: 'FIRST_LIVE' as const,
      };
    }
    return {
      ...f,
      epssSource: f.epssSource ?? ('ESTIMATED' as const),
    };
  });

  return {
    findings: enriched,
    hydratedCount,
    totalCvesQueried: uniqueCount,
    usedLiveApi: scoreMap.size > 0,
  };
}
