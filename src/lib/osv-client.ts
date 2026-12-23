import { BUNDLED_OSV_ADVISORIES } from '@/src/data/bundled-advisories';
import { getCachedOsvAdvisory, pruneOsvCache, putCachedOsvAdvisory } from '@/src/lib/indexeddb';
import { AirGapBlockedError, recordNetworkAudit } from '@/src/lib/network-guard';
import { mapWithConcurrency, resilientFetch } from '@/src/lib/http-resilience';
import { sanitizeReferences } from '@/src/lib/sanitize';
import { isVersionAffectedByRange } from '@/src/lib/semver';
import type { NetworkMode, OsvAdvisory, ParsedPackage } from '@/src/types/vulnlens';

interface OsvBatchQueryItem {
  package: {
    ecosystem: string;
    name: string;
  };
  version: string;
  page_token?: string;
}

interface OsvBatchStub {
  id: string;
  modified?: string;
}

interface OsvBatchResponse {
  results?: Array<{
    vulns?: OsvBatchStub[];
    next_page_token?: string;
  }>;
}

export interface OsvQueryExecutionSummary {
  advisoriesByPackageKey: Map<string, OsvAdvisory[]>;
  liveQueriesCount: number;
  cacheHitsCount: number;
  bundledMatchesCount: number;
  airGapFallbackUsed: boolean;
  errorMessage?: string;
}

export function packageKey(ecosystem: string, name: string, version: string): string {
  return `${ecosystem.toLowerCase()}::${name.toLowerCase()}::${version.trim()}`;
}

export function matchBundledAdvisories(pkg: ParsedPackage): OsvAdvisory[] {
  if (pkg.ecosystem === 'Docker') return [];
  const matches: OsvAdvisory[] = [];
  for (const adv of BUNDLED_OSV_ADVISORIES) {
    const affectedList = adv.affected || [];
    const hit = affectedList.some((aff) => {
      if (aff.package.ecosystem.toLowerCase() !== pkg.ecosystem.toLowerCase()) return false;
      if (aff.package.name.toLowerCase() !== pkg.name.toLowerCase()) return false;
      if (aff.versions && aff.versions.includes(pkg.version)) return true;
      if (aff.ranges) {
        return aff.ranges.some((r) => isVersionAffectedByRange(pkg.version, r.events));
      }
      return false;
    });
    if (hit) {
      matches.push({ ...adv, source: 'BUNDLED_SNAPSHOT' });
    }
  }
  return matches;
}

async function fetchFullOsvAdvisory(
  stub: OsvBatchStub,
  signal?: AbortSignal
): Promise<{ advisory: OsvAdvisory | null; fromCache: boolean }> {
  const modified = stub.modified || 'unknown';
  const cached = await getCachedOsvAdvisory(stub.id, modified);
  if (cached) {
    recordNetworkAudit({
      method: 'CACHE',
      url: `indexeddb://osv_cache/${stub.id}@${modified}`,
      status: 'CACHE_HIT',
      payloadSummary: `Served advisory ${stub.id} from local IndexedDB cache`,
    });
    return { advisory: cached, fromCache: true };
  }

  const res = await resilientFetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(stub.id)}`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal,
  });

  if (!res.ok) {
    return { advisory: null, fromCache: false };
  }

  const data = (await res.json()) as OsvAdvisory;
  const fullAdvisory: OsvAdvisory = {
    ...data,
    references: sanitizeReferences(data.references),
    modified: data.modified || modified,
    source: 'OSV_LIVE',
  };
  await putCachedOsvAdvisory(fullAdvisory);
  return { advisory: fullAdvisory, fromCache: false };
}

const OSV_SUPPORTED_ECOSYSTEMS = new Set([
  'Maven',
  'npm',
  'PyPI',
  'Go',
  'crates.io',
  'NuGet',
  'Packagist',
  'RubyGems',
  'Debian',
  'Alpine',
]);

export async function queryVulnerabilitiesForPackages(
  packages: ParsedPackage[],
  mode: NetworkMode,
  onProgress?: (msg: string) => void,
  signal?: AbortSignal,
  options?: { maxHydrate?: number }
): Promise<OsvQueryExecutionSummary> {
  const advisoriesByPackageKey = new Map<string, OsvAdvisory[]>();
  const scannable = packages.filter((p) => OSV_SUPPORTED_ECOSYSTEMS.has(p.ecosystem));

  // Deduplicate identical (ecosystem, name, version) coordinates
  const uniqueMap = new Map<string, ParsedPackage>();
  for (const pkg of scannable) {
    const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
    if (!uniqueMap.has(key)) {
      uniqueMap.set(key, pkg);
    }
  }
  const uniquePackages = Array.from(uniqueMap.values());

  let bundledMatchesCount = 0;
  for (const pkg of uniquePackages) {
    const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
    const bundled = matchBundledAdvisories(pkg);
    if (bundled.length > 0) {
      advisoriesByPackageKey.set(key, bundled);
      bundledMatchesCount += bundled.length;
    }
  }

  if (mode === 'AIR_GAPPED' || uniquePackages.length === 0) {
    return {
      advisoriesByPackageKey,
      liveQueriesCount: 0,
      cacheHitsCount: 0,
      bundledMatchesCount,
      airGapFallbackUsed: mode === 'AIR_GAPPED',
    };
  }

  // LIVE OSV LOOKUP MODE:
  // Strictly send ONLY { package: { ecosystem, name }, version } — zero filenames or source code.
  // Preserve exact array index correspondence and paginate next_page_token per query!
  const collectedStubsByPkgIndex = new Map<number, Map<string, OsvBatchStub>>();
  let liveQueriesCount = 0;
  let cacheHitsCount = 0;

  try {
    const BATCH_SIZE = 100;
    for (let start = 0; start < uniquePackages.length; start += BATCH_SIZE) {
      const slice = uniquePackages.slice(start, start + BATCH_SIZE);
      onProgress?.(
        `Querying OSV.dev batch API (${Math.min(start + slice.length, uniquePackages.length)}/${uniquePackages.length} packages)...`
      );

      // Pending queue preserves original index into `uniquePackages`
      let pending: Array<{ origIndex: number; query: OsvBatchQueryItem }> = slice.map(
        (pkg, offset) => ({
          origIndex: start + offset,
          query: {
            package: { ecosystem: pkg.ecosystem, name: pkg.name },
            version: pkg.version,
          },
        })
      );

      let safetyPages = 0;
      while (pending.length > 0 && safetyPages < 8) {
        safetyPages++;
        liveQueriesCount++;

        const response = await resilientFetch('https://api.osv.dev/v1/querybatch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ queries: pending.map((item) => item.query) }),
          signal,
        });

        if (!response.ok) {
          throw new Error(`OSV querybatch HTTP ${response.status}`);
        }

        const payload = (await response.json()) as OsvBatchResponse;
        const results = payload.results || [];
        const nextPending: Array<{ origIndex: number; query: OsvBatchQueryItem }> = [];

        // Preserve exact 1:1 array index correspondence
        for (let i = 0; i < pending.length; i++) {
          const { origIndex, query } = pending[i];
          const resItem = results[i];
          if (!resItem) continue;

          if (resItem.vulns && resItem.vulns.length > 0) {
            if (!collectedStubsByPkgIndex.has(origIndex)) {
              collectedStubsByPkgIndex.set(origIndex, new Map());
            }
            const stubMap = collectedStubsByPkgIndex.get(origIndex)!;
            for (const stub of resItem.vulns) {
              if (stub.id) {
                stubMap.set(stub.id, stub);
              }
            }
          }

          if (resItem.next_page_token) {
            nextPending.push({
              origIndex,
              query: {
                ...query,
                page_token: resItem.next_page_token,
              },
            });
          }
        }

        pending = nextPending;
      }
    }

    // Deduplicate all unique vulnerability IDs across all packages and hydrate full details
    const uniqueStubs = new Map<string, OsvBatchStub>();
    for (const stubMap of collectedStubsByPkgIndex.values()) {
      for (const [id, stub] of stubMap.entries()) {
        uniqueStubs.set(id, stub);
      }
    }

    const hydratedById = new Map<string, OsvAdvisory>();
    const MAX_LIVE_HYDRATE = options?.maxHydrate ?? 250;
    const truncatedCount = Math.max(0, uniqueStubs.size - MAX_LIVE_HYDRATE);
    let failedHydrations = 0;
    const stubArray = Array.from(uniqueStubs.values())
      .sort((a, b) => (b.modified || '').localeCompare(a.modified || ''))
      .slice(0, MAX_LIVE_HYDRATE);
    const CONCURRENCY = 12;

    if (stubArray.length > 0) {
      onProgress?.(`Hydrating live OSV advisories (0/${stubArray.length})...`);
    }
    // Rolling worker pool: a free slot immediately picks up the next advisory,
    // so one slow response no longer stalls a whole fixed-size chunk.
    const settled = await mapWithConcurrency(
      stubArray,
      CONCURRENCY,
      (s) => fetchFullOsvAdvisory(s, signal),
      {
        signal,
        onSettled: (done, total) => {
          if (done === total || done % CONCURRENCY === 0) {
            onProgress?.(`Hydrating live OSV advisories (${done}/${total})...`);
          }
        },
      }
    );
    for (const res of settled) {
      if (res.status === 'fulfilled' && res.value.advisory) {
        hydratedById.set(res.value.advisory.id, res.value.advisory);
        if (res.value.fromCache) {
          cacheHitsCount++;
        } else {
          liveQueriesCount++;
        }
      } else {
        failedHydrations++;
      }
    }

    // Keep the local advisory cache bounded. Only needed when new advisories were written;
    // runs in the background and never fails the scan.
    if (hydratedById.size > cacheHitsCount) {
      void pruneOsvCache();
    }

    // Merge hydrated live/cached advisories with package keys
    for (const [origIdx, stubMap] of collectedStubsByPkgIndex.entries()) {
      const pkg = uniquePackages[origIdx];
      const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
      const existing = advisoriesByPackageKey.get(key) || [];
      const existingIds = new Set(
        existing.flatMap((a) => [a.id, ...(a.aliases || [])]).map((s) => s.toUpperCase())
      );

      const merged = [...existing];
      for (const stub of stubMap.values()) {
        const full = hydratedById.get(stub.id);
        if (!full) continue;
        const candidateIds = [full.id, ...(full.aliases || [])].map((s) => s.toUpperCase());
        const duplicateIdx = merged.findIndex((m) => {
          const mIds = [m.id, ...(m.aliases || [])].map((s) => s.toUpperCase());
          return candidateIds.some((cid) => mIds.includes(cid));
        });
        if (duplicateIdx >= 0) {
          // Prefer live/cached OSV data over bundled snapshot
          merged[duplicateIdx] = full;
        } else if (!candidateIds.some((cid) => existingIds.has(cid))) {
          merged.push(full);
          candidateIds.forEach((cid) => existingIds.add(cid));
        }
      }
      advisoriesByPackageKey.set(key, merged);
    }

    const warnings: string[] = [];
    if (truncatedCount > 0) {
      warnings.push(`${truncatedCount} additional OSV advisories capped at ${MAX_LIVE_HYDRATE}`);
    }
    if (failedHydrations > 0) {
      warnings.push(`${failedHydrations} advisory hydration request${failedHydrations === 1 ? '' : 's'} failed`);
    }

    return {
      advisoriesByPackageKey,
      liveQueriesCount,
      cacheHitsCount,
      bundledMatchesCount,
      airGapFallbackUsed: false,
      errorMessage:
        warnings.length > 0 ? `Partial OSV enrichment: ${warnings.join('; ')}.` : undefined,
    };
  } catch (err) {
    const isBlocked = err instanceof AirGapBlockedError;
    return {
      advisoriesByPackageKey,
      liveQueriesCount,
      cacheHitsCount,
      bundledMatchesCount,
      airGapFallbackUsed: true,
      errorMessage: isBlocked
        ? err.message
        : `Live OSV lookup fell back to local snapshot (${err instanceof Error ? err.message : 'network error'}).`,
    };
  }
}
