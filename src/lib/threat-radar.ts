import { BUNDLED_CISA_KEV_CATALOG } from '@/src/data/cisa-kev-snapshot';
import {
  buildBundledRadarSnapshot,
  CLOUD_IAC_OSV_TARGETS,
  ECOSYSTEM_WATCHLIST_PACKAGES,
  KEYWORD_TO_OSV_PACKAGES,
  type OsvNativeEcosystem,
} from '@/src/data/radar-snapshot';
import { loadRadarFeedFromDb, saveRadarFeedToDb } from '@/src/lib/indexeddb';
import { AirGapBlockedError } from '@/src/lib/network-guard';
import { mapWithConcurrency, resilientFetch } from '@/src/lib/http-resilience';
import { sanitizeReferences } from '@/src/lib/sanitize';
import { extractFixedVersionFromEvents } from '@/src/lib/semver';
import { findMatchingRule, mapCweToOwasp } from '@/src/rules';
import type {
  CisaKevCatalog,
  CisaKevEntry,
  IntelligenceSource,
  NetworkMode,
  OsvAdvisory,
  ParsedPackage,
  RadarEcosystem,
  RadarVulnerability,
  Severity,
} from '@/src/types/vulnlens';

export interface SourceFetchStatus {
  source: 'GHSA' | 'OSV' | 'NVD' | 'CISA_KEV';
  state: 'live' | 'cached' | 'cors_fallback' | 'offline';
  count: number;
  detail: string;
}

export interface RadarSyncResult {
  items: RadarVulnerability[];
  syncedAt: string;
  statuses: SourceFetchStatus[];
}

export interface LiveGlobalSearchResult {
  readonly query: string;
  readonly items: RadarVulnerability[];
  readonly totalOsvMatches: number;
  readonly totalNvdMatches: number;
  readonly summary: string;
}

const VALID_RADAR_ECOSYSTEMS = new Set<RadarEcosystem>([
  'Cloud / IaC',
  'npm',
  'PyPI',
  'Maven',
  'Go',
  'crates.io',
  'NuGet',
  'Debian',
  'Alpine',
]);

const VALID_OSV_NATIVE_ECOSYSTEMS = new Set<OsvNativeEcosystem>([
  'npm',
  'PyPI',
  'Maven',
  'Go',
  'crates.io',
  'NuGet',
  'Debian',
  'Alpine',
]);

function normalizeIsoTimestamp(raw?: string): string {
  if (!raw) return new Date().toISOString();
  const trimmed = raw.trim();
  // NIST NVD 2.0 timestamps omit the trailing 'Z' even though they are UTC
  if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?$/.test(trimmed)) {
    return `${trimmed}Z`;
  }
  return trimmed;
}

function estimateEpss(
  severity: Severity,
  hasKev: boolean
): { epssScore: number; epssPercentile: number } {
  if (hasKev) return { epssScore: 0.91, epssPercentile: 99.5 };
  if (severity === 'CRITICAL') return { epssScore: 0.64, epssPercentile: 97.8 };
  if (severity === 'HIGH') return { epssScore: 0.28, epssPercentile: 91.2 };
  if (severity === 'MEDIUM') return { epssScore: 0.09, epssPercentile: 76.5 };
  return { epssScore: 0.02, epssPercentile: 41.0 };
}

function severityFromCvss(score: number): Severity {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

function fallbackCvssFromSeverityLabel(raw?: string | null): number {
  const sev = (raw || '').toUpperCase();
  if (sev === 'CRITICAL') return 9.4;
  if (sev === 'HIGH') return 7.8;
  if (sev === 'MODERATE' || sev === 'MEDIUM') return 5.8;
  if (sev === 'LOW') return 3.1;
  return 5.5;
}

function isCloudIacText(text: string): boolean {
  const lower = text.toLowerCase();
  return (
    lower.includes('hashicorp') ||
    lower.includes('vault') ||
    lower.includes('terraform') ||
    lower.includes('consul') ||
    lower.includes('nomad') ||
    lower.includes('boundary') ||
    lower.includes('packer') ||
    lower.includes('azure') ||
    lower.includes('entra id') ||
    lower.includes('@azure/') ||
    lower.includes('com.azure') ||
    lower.includes('aws-sdk') ||
    lower.includes('boto3') ||
    lower.includes('amazon web services') ||
    lower.includes('google cloud') ||
    lower.includes('kubernetes') ||
    /\bk8s\b/.test(lower) ||
    lower.includes('ingress-nginx') ||
    /\bhelm\b/.test(lower) ||
    lower.includes('argoproj') ||
    lower.includes('argo cd') ||
    lower.includes('argocd') ||
    lower.includes('containerd') ||
    lower.includes('envoy') ||
    lower.includes('vmware vcenter') ||
    lower.includes('vmware esxi') ||
    lower.includes('vmware aria') ||
    lower.includes('vmware nsx') ||
    lower.includes('vmware vsphere') ||
    lower.includes('vmware horizon') ||
    lower.includes('vcenter') ||
    lower.includes('fortinet') ||
    lower.includes('fortios') ||
    lower.includes('palo alto') ||
    lower.includes('pan-os') ||
    lower.includes('cisco') ||
    lower.includes('citrix') ||
    lower.includes('ivanti')
  );
}

function inferRadarEcosystemFromText(text: string): RadarEcosystem {
  if (isCloudIacText(text)) {
    return 'Cloud / IaC';
  }
  const lower = text.toLowerCase();
  if (
    lower.includes('maven') ||
    lower.includes('spring') ||
    lower.includes('apache') ||
    lower.includes('java') ||
    lower.includes('tomcat') ||
    lower.includes('jackson') ||
    lower.includes('log4j')
  ) {
    return 'Maven';
  }
  if (
    lower.includes('npm') ||
    lower.includes('node') ||
    lower.includes('javascript') ||
    lower.includes('typescript') ||
    lower.includes('react') ||
    lower.includes('next.js') ||
    lower.includes('express')
  ) {
    return 'npm';
  }
  if (
    lower.includes('python') ||
    lower.includes('pypi') ||
    lower.includes('django') ||
    lower.includes('flask') ||
    lower.includes('fastapi')
  ) {
    return 'PyPI';
  }
  if (lower.includes('golang') || lower.includes(' go ')) return 'Go';
  if (lower.includes('rust') || lower.includes('cargo') || lower.includes('crate')) return 'crates.io';
  if (
    lower.includes('nuget') ||
    lower.includes('dotnet') ||
    lower.includes('aspnet') ||
    lower.includes('.net')
  ) {
    return 'NuGet';
  }
  if (lower.includes('alpine')) return 'Alpine';
  return 'Debian';
}

function normalizeOsvEcosystem(raw?: string, fallback: RadarEcosystem = 'Maven'): RadarEcosystem {
  if (!raw) return fallback;
  if (VALID_RADAR_ECOSYSTEMS.has(raw as RadarEcosystem)) return raw as RadarEcosystem;
  const lower = raw.toLowerCase();
  if (lower.startsWith('debian')) return 'Debian';
  if (lower.startsWith('alpine')) return 'Alpine';
  if (lower === 'npm') return 'npm';
  if (lower === 'pypi' || lower === 'pip') return 'PyPI';
  if (lower === 'maven') return 'Maven';
  if (lower === 'go') return 'Go';
  if (lower === 'crates.io' || lower === 'rust') return 'crates.io';
  if (lower === 'nuget') return 'NuGet';
  return fallback;
}

function mapOsvAdvisoryToRadar(
  adv: OsvAdvisory,
  fallbackEco: RadarEcosystem,
  fallbackPkg: string,
  kevMap: Map<string, CisaKevEntry>,
  preferredRadarEco?: RadarEcosystem
): RadarVulnerability {
  const cveId = (adv.aliases?.find((a) => a.startsWith('CVE-')) || adv.id).toUpperCase();
  const aff =
    adv.affected?.find((a) => a.package?.name?.toLowerCase() === fallbackPkg.toLowerCase()) ||
    adv.affected?.[0];
  const pkgName = aff?.package?.name || fallbackPkg;
  const normalizedEco = normalizeOsvEcosystem(aff?.package?.ecosystem, fallbackEco);
  const eco: RadarEcosystem =
    preferredRadarEco === 'Cloud / IaC' || isCloudIacText(`${pkgName} ${adv.summary || ''}`)
      ? 'Cloud / IaC'
      : normalizedEco;
  const events = aff?.ranges?.[0]?.events || [];
  const introduced = events.find((e) => e.introduced)?.introduced || '0';
  const fixed = extractFixedVersionFromEvents(events);
  const affectedRange = fixed ? `>= ${introduced}, < ${fixed}` : `>= ${introduced}`;
  const dbSev = adv.database_specific?.severity?.toUpperCase();
  const cvssScore =
    typeof adv.database_specific?.cvss_score === 'number' && adv.database_specific.cvss_score > 0
      ? adv.database_specific.cvss_score
      : fallbackCvssFromSeverityLabel(dbSev);
  const severity = severityFromCvss(cvssScore);
  const cweIds =
    Array.isArray(adv.database_specific?.cwe_ids) && adv.database_specific.cwe_ids.length > 0
      ? adv.database_specific.cwe_ids
      : ['CWE-1035'];
  const mapped = mapCweToOwasp(cweIds);
  const kevEntry = kevMap.get(cveId);
  const epss = estimateEpss(severity, Boolean(kevEntry));
  const rule = findMatchingRule({ packageName: pkgName, cveId, cweIds, ecosystem: eco });

  const publishedAt = normalizeIsoTimestamp(adv.published || adv.modified);
  const modifiedAt = normalizeIsoTimestamp(adv.modified || adv.published);

  return {
    id: `osv-live-${eco}-${adv.id}`,
    cveId,
    advisoryId: adv.id,
    source: 'OSV',
    title: adv.summary || `${pkgName} advisory (${cveId})`,
    summary: adv.details || adv.summary || 'Advisory fetched live from OSV.dev public API.',
    ecosystem: eco,
    packageName: pkgName,
    affectedRange,
    fixedVersion: fixed,
    severity,
    cvssScore: Number(cvssScore.toFixed(1)),
    epssScore: epss.epssScore,
    epssPercentile: epss.epssPercentile,
    cweIds,
    ...mapped,
    publishedAt,
    modifiedAt,
    kevEntry,
    references: sanitizeReferences(adv.references),
    matchedRuleId: rule?.id,
  };
}

interface GhsaApiAdvisory {
  ghsa_id?: string;
  cve_id?: string | null;
  html_url?: string;
  summary?: string;
  description?: string;
  severity?: string | null;
  published_at?: string;
  updated_at?: string;
  cvss?: { score?: number | null; vector_string?: string | null };
  cvss_severities?: {
    cvss_v3?: { score?: number | null };
    cvss_v4?: { score?: number | null };
  };
  cwes?: Array<{ cwe_id?: string; name?: string }>;
  references?: string[];
  vulnerabilities?: Array<{
    package?: { ecosystem?: string; name?: string };
    vulnerable_version_range?: string | null;
    first_patched_version?: string | null;
  }>;
}

function mapGhsaToRadar(
  adv: GhsaApiAdvisory,
  kevMap: Map<string, CisaKevEntry>
): RadarVulnerability | null {
  const advisoryId = (adv.ghsa_id || adv.cve_id || '').toUpperCase();
  if (!advisoryId) return null;
  const cveId = (adv.cve_id || advisoryId).toUpperCase();
  const primaryVuln = adv.vulnerabilities?.[0];
  const rawEco = primaryVuln?.package?.ecosystem;
  const pkgName = primaryVuln?.package?.name || cveId;
  const eco: RadarEcosystem = isCloudIacText(`${pkgName} ${adv.summary || ''}`)
    ? 'Cloud / IaC'
    : rawEco
    ? normalizeOsvEcosystem(rawEco, inferRadarEcosystemFromText(`${pkgName} ${adv.summary || ''}`))
    : inferRadarEcosystemFromText(`${pkgName} ${adv.summary || ''}`);

  const rawScore =
    (typeof adv.cvss_severities?.cvss_v4?.score === 'number' && adv.cvss_severities.cvss_v4.score > 0
      ? adv.cvss_severities.cvss_v4.score
      : null) ??
    (typeof adv.cvss_severities?.cvss_v3?.score === 'number' && adv.cvss_severities.cvss_v3.score > 0
      ? adv.cvss_severities.cvss_v3.score
      : null) ??
    (typeof adv.cvss?.score === 'number' && adv.cvss.score > 0 ? adv.cvss.score : null) ??
    fallbackCvssFromSeverityLabel(adv.severity);

  const severity = severityFromCvss(rawScore);
  const cweIds = (adv.cwes || [])
    .map((c) => c.cwe_id || '')
    .filter((id) => id.startsWith('CWE-'));
  const finalCwes = cweIds.length > 0 ? cweIds : ['CWE-1035'];
  const mapped = mapCweToOwasp(finalCwes);
  const kevEntry = kevMap.get(cveId);
  const epss = estimateEpss(severity, Boolean(kevEntry));
  const rule = findMatchingRule({ packageName: pkgName, cveId, cweIds: finalCwes, ecosystem: eco });

  const refs: Array<{ type: string; url?: string }> = [];
  if (adv.html_url) refs.push({ type: 'ADVISORY', url: adv.html_url });
  for (const r of (adv.references || []).slice(0, 3)) {
    refs.push({ type: 'WEB', url: r });
  }

  return {
    id: `ghsa-live-${advisoryId}`,
    cveId,
    advisoryId,
    source: 'GHSA',
    title: adv.summary || `${pkgName} security advisory (${cveId})`,
    summary: adv.description || adv.summary || 'Real-time reviewed advisory from GitHub Advisory Database (GHSA).',
    ecosystem: eco,
    packageName: pkgName,
    affectedRange: primaryVuln?.vulnerable_version_range || 'See GHSA advisory',
    fixedVersion: primaryVuln?.first_patched_version || undefined,
    severity,
    cvssScore: Number(rawScore.toFixed(1)),
    epssScore: epss.epssScore,
    epssPercentile: epss.epssPercentile,
    cweIds: finalCwes,
    ...mapped,
    publishedAt: normalizeIsoTimestamp(adv.published_at || adv.updated_at),
    modifiedAt: normalizeIsoTimestamp(adv.updated_at || adv.published_at),
    kevEntry,
    references: sanitizeReferences(refs),
    matchedRuleId: rule?.id,
  };
}

/**
 * Fetches the newest real-time reviewed advisories from the public GitHub Advisory Database
 * (updated minute-by-minute across npm, Maven, PyPI, Go, Rust, NuGet, with full CORS support).
 */
async function fetchGhsaLiveFeed(
  kevMap: Map<string, CisaKevEntry>,
  searchQuery?: string
): Promise<{ items: RadarVulnerability[]; status: SourceFetchStatus }> {
  try {
    let url = 'https://api.github.com/advisories?type=reviewed&sort=published&direction=desc&per_page=30';
    if (searchQuery) {
      const trimmed = searchQuery.trim();
      if (/^CVE-\d{4}-\d{4,}$/i.test(trimmed)) {
        url = `https://api.github.com/advisories?cve_id=${encodeURIComponent(trimmed.toUpperCase())}`;
      } else if (/^GHSA-[a-z0-9-]+$/i.test(trimmed)) {
        url = `https://api.github.com/advisories?ghsa_id=${encodeURIComponent(trimmed.toLowerCase())}`;
      } else {
        url = `https://api.github.com/advisories?affects=${encodeURIComponent(trimmed)}&sort=published&direction=desc&per_page=20`;
      }
    }

    const res = await resilientFetch(url, {
      method: 'GET',
      headers: { Accept: 'application/vnd.github+json' },
    });
    if (!res.ok) {
      return {
        items: [],
        status: {
          source: 'GHSA',
          state: 'cors_fallback',
          count: 0,
          detail: `GitHub Advisory API HTTP ${res.status} — rate-limit fallback`,
        },
      };
    }

    const raw = (await res.json()) as GhsaApiAdvisory[];
    const items = (Array.isArray(raw) ? raw : [])
      .map((adv) => mapGhsaToRadar(adv, kevMap))
      .filter((x): x is RadarVulnerability => Boolean(x));

    return {
      items,
      status: {
        source: 'GHSA',
        state: items.length > 0 ? 'live' : 'cors_fallback',
        count: items.length,
        detail:
          items.length > 0
            ? `Live GitHub Advisories: ${items.length} latest reviewed CVEs`
            : 'GitHub Advisory API returned no matches',
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
      status: {
        source: 'GHSA',
        state: 'cors_fallback',
        count: 0,
        detail: 'GitHub Advisory API unavailable — using local snapshot',
      },
    };
  }
}

/**
 * Queries OSV.dev's CORS-friendly /v1/querybatch + /v1/vulns/{id} API across the active
 * Tech Stack Profile watchlist AND any packages parsed from the user's uploaded manifests.
 */
async function fetchOsvLiveWatchlistFeed(
  ecosystems: RadarEcosystem[],
  kevMap: Map<string, CisaKevEntry>,
  repoPackages: ParsedPackage[] = [],
  maxHydrate = 30
): Promise<{ items: RadarVulnerability[]; totalDiscovered: number; status: SourceFetchStatus }> {
  const queryTargets: Array<{
    osvEcosystem: OsvNativeEcosystem;
    radarEcosystem: RadarEcosystem;
    name: string;
  }> = [];
  const seenTarget = new Set<string>();

  const addTarget = (
    osvEcosystem: OsvNativeEcosystem,
    name: string,
    radarEcosystem: RadarEcosystem = osvEcosystem
  ) => {
    const key = `${osvEcosystem}::${name.toLowerCase()}`;
    if (seenTarget.has(key)) return;
    seenTarget.add(key);
    queryTargets.push({ osvEcosystem, radarEcosystem, name });
  };

  for (const pkg of repoPackages.slice(0, 12)) {
    if (VALID_OSV_NATIVE_ECOSYSTEMS.has(pkg.ecosystem as OsvNativeEcosystem)) {
      const nativeEco = pkg.ecosystem as OsvNativeEcosystem;
      addTarget(nativeEco, pkg.name, isCloudIacText(pkg.name) ? 'Cloud / IaC' : nativeEco);
    }
  }

  const targetEcos =
    ecosystems.length > 0 ? ecosystems : (['Cloud / IaC', 'Maven', 'npm', 'PyPI'] as RadarEcosystem[]);
  const perEcoLimit = targetEcos.length <= 2 ? 6 : targetEcos.length <= 4 ? 4 : 3;

  for (const eco of targetEcos) {
    if (eco === 'Cloud / IaC') {
      const cloudLimit = targetEcos.length <= 2 ? 12 : 8;
      for (const target of CLOUD_IAC_OSV_TARGETS.slice(0, cloudLimit)) {
        addTarget(target.osvEcosystem, target.name, 'Cloud / IaC');
      }
      continue;
    }
    const list = ECOSYSTEM_WATCHLIST_PACKAGES[eco] || [];
    for (const pkgName of list.slice(0, perEcoLimit)) {
      addTarget(eco, pkgName, isCloudIacText(pkgName) ? 'Cloud / IaC' : eco);
    }
  }

  if (queryTargets.length === 0) {
    return {
      items: [],
      totalDiscovered: 0,
      status: {
        source: 'OSV',
        state: 'offline',
        count: 0,
        detail: 'No ecosystems selected',
      },
    };
  }

  try {
    const batchRes = await resilientFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: queryTargets.map((t) => ({
          package: { name: t.name, ecosystem: t.osvEcosystem },
        })),
      }),
    });

    if (!batchRes.ok) {
      return {
        items: [],
        totalDiscovered: 0,
        status: {
          source: 'OSV',
          state: 'cors_fallback',
          count: 0,
          detail: `OSV API HTTP ${batchRes.status} — using local snapshot`,
        },
      };
    }

    const batchJson = (await batchRes.json()) as {
      results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
    };

    const candidates = new Map<
      string,
      { id: string; modified: string; eco: RadarEcosystem; osvEco: OsvNativeEcosystem; pkg: string }
    >();

    (batchJson.results || []).forEach((resEntry, idx) => {
      const target = queryTargets[idx];
      if (!target || !Array.isArray(resEntry.vulns)) return;
      for (const v of resEntry.vulns) {
        if (!v?.id) continue;
        const mod = v.modified || '';
        const prev = candidates.get(v.id);
        if (!prev || mod > prev.modified) {
          candidates.set(v.id, {
            id: v.id,
            modified: mod,
            eco: target.radarEcosystem,
            osvEco: target.osvEcosystem,
            pkg: target.name,
          });
        }
      }
    });

    const totalDiscovered = candidates.size;
    const perTarget = new Map<
      string,
      Array<{ id: string; modified: string; eco: RadarEcosystem; osvEco: OsvNativeEcosystem; pkg: string }>
    >();
    for (const c of candidates.values()) {
      const k = `${c.osvEco}::${c.pkg.toLowerCase()}`;
      const list = perTarget.get(k) || [];
      list.push(c);
      perTarget.set(k, list);
    }
    for (const list of perTarget.values()) {
      list.sort((a, b) => b.modified.localeCompare(a.modified));
    }

    const orderedBuckets = queryTargets
      .map((t) => perTarget.get(`${t.osvEcosystem}::${t.name.toLowerCase()}`) || [])
      .filter((b) => b.length > 0);

    const newest: Array<{
      id: string;
      modified: string;
      eco: RadarEcosystem;
      osvEco: OsvNativeEcosystem;
      pkg: string;
    }> = [];
    let round = 0;
    while (newest.length < maxHydrate) {
      let addedAny = false;
      for (const bucket of orderedBuckets) {
        if (round < bucket.length && newest.length < maxHydrate) {
          newest.push(bucket[round]);
          addedAny = true;
        }
      }
      if (!addedAny) break;
      round += 1;
    }

    const hydrated: RadarVulnerability[] = [];
    const settled = await mapWithConcurrency(newest, 8, async (entry) => {
      const r = await resilientFetch(
        `https://api.osv.dev/v1/vulns/${encodeURIComponent(entry.id)}`,
        { method: 'GET' }
      );
      if (!r.ok) return null;
      const adv = (await r.json()) as OsvAdvisory;
      return mapOsvAdvisoryToRadar(adv, entry.osvEco, entry.pkg, kevMap, entry.eco);
    });
    for (const s of settled) {
      if (s.status === 'fulfilled' && s.value) {
        hydrated.push(s.value);
      }
    }

    return {
      items: hydrated,
      totalDiscovered,
      status: {
        source: 'OSV',
        state: hydrated.length > 0 ? 'live' : 'cors_fallback',
        count: hydrated.length,
        detail:
          hydrated.length > 0
            ? `Live OSV.dev: ${hydrated.length} hydrated (${totalDiscovered} tracked across ${queryTargets.length} packages)`
            : 'OSV API unavailable — serving local snapshot',
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
      totalDiscovered: 0,
      status: {
        source: 'OSV',
        state: 'cors_fallback',
        count: 0,
        detail: 'Network fallback to bundled OSV snapshot',
      },
    };
  }
}

interface NvdCveResponse {
  totalResults?: number;
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      lastModified?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      weaknesses?: Array<{ description?: Array<{ value?: string }> }>;
      configurations?: Array<{
        nodes?: Array<{
          cpeMatch?: Array<{ criteria?: string; versionEndExcluding?: string }>;
        }>;
      }>;
      metrics?: {
        cvssMetricV40?: Array<{ cvssData?: { baseScore?: number } }>;
        cvssMetricV31?: Array<{ cvssData?: { baseScore?: number } }>;
        cvssMetricV30?: Array<{ cvssData?: { baseScore?: number } }>;
      };
      references?: Array<{ url?: string }>;
    };
  }>;
}

function extractNvdProductFromCpe(
  configurations?: NonNullable<NonNullable<NvdCveResponse['vulnerabilities']>[number]['cve']>['configurations']
): { packageName?: string; fixedVersion?: string } {
  for (const cfg of configurations || []) {
    for (const node of cfg.nodes || []) {
      for (const match of node.cpeMatch || []) {
        const parts = (match.criteria || '').split(':');
        if (parts.length >= 5 && parts[3] && parts[4] && parts[4] !== '*') {
          return {
            packageName: `${parts[3]}/${parts[4]}`,
            fixedVersion: match.versionEndExcluding || undefined,
          };
        }
      }
    }
  }
  return {};
}

function mapNvdResponseToRadar(
  data: NvdCveResponse,
  kevMap: Map<string, CisaKevEntry>,
  preferredEco?: RadarEcosystem
): RadarVulnerability[] {
  const items: RadarVulnerability[] = [];
  for (const entry of data.vulnerabilities || []) {
    const cve = entry.cve;
    if (!cve?.id) continue;
    const desc =
      cve.descriptions?.find((d) => d.lang === 'en')?.value ||
      cve.descriptions?.[0]?.value ||
      'NIST NVD 2.0 vulnerability record.';
    const score =
      cve.metrics?.cvssMetricV40?.[0]?.cvssData?.baseScore ??
      cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
      cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
      7.0;
    const severity = severityFromCvss(score);
    const cweIds = (cve.weaknesses || [])
      .flatMap((w) => w.description || [])
      .map((d) => d.value || '')
      .filter((v) => v.startsWith('CWE-'));
    const finalCwes = cweIds.length > 0 ? cweIds : ['CWE-1035'];
    const mapped = mapCweToOwasp(finalCwes);
    const kevEntry = kevMap.get(cve.id.toUpperCase());
    const epss = estimateEpss(severity, Boolean(kevEntry));
    const cpeInfo = extractNvdProductFromCpe(cve.configurations);
    const packageName = cpeInfo.packageName || cve.id.toUpperCase();
    const ecosystem = preferredEco || inferRadarEcosystemFromText(`${packageName} ${desc}`);
    const rule = findMatchingRule({
      packageName,
      cveId: cve.id.toUpperCase(),
      cweIds: finalCwes,
      ecosystem,
    });

    items.push({
      id: `nvd-live-${cve.id}`,
      cveId: cve.id.toUpperCase(),
      advisoryId: cve.id.toUpperCase(),
      source: 'NVD',
      title: desc.length > 120 ? `${desc.slice(0, 117)}...` : desc,
      summary: desc,
      ecosystem,
      packageName,
      affectedRange: cpeInfo.fixedVersion ? `< ${cpeInfo.fixedVersion}` : 'See NVD CPE configuration',
      fixedVersion: cpeInfo.fixedVersion,
      severity,
      cvssScore: Number(score.toFixed(1)),
      epssScore: epss.epssScore,
      epssPercentile: epss.epssPercentile,
      cweIds: finalCwes,
      ...mapped,
      publishedAt: normalizeIsoTimestamp(cve.published),
      modifiedAt: normalizeIsoTimestamp(cve.lastModified || cve.published),
      kevEntry,
      references: sanitizeReferences(
        (cve.references || []).slice(0, 4).map((r) => ({ type: 'ADVISORY', url: r.url }))
      ),
      matchedRuleId: rule?.id,
    });
  }
  return items.sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
}

/**
 * Fetches NIST NVD 2.0 CVEs. Because NVD returns windows in ascending order (oldest first),
 * we query the last 24h (widening to 72h if quiet) and jump directly to the newest tail
 * via startIndex so the freshest hourly CVEs always surface first.
 */
async function fetchNvd2Feed(
  kevMap: Map<string, CisaKevEntry>,
  keyword?: string
): Promise<{ items: RadarVulnerability[]; totalResults: number; status: SourceFetchStatus }> {
  try {
    if (keyword) {
      const trimmed = keyword.trim();
      const isDirectCve = /^CVE-\d{4}-\d{4,}$/i.test(trimmed);
      const pageSize = 20;
      const baseUrl = isDirectCve
        ? `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(trimmed.toUpperCase())}`
        : `https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=${encodeURIComponent(trimmed)}&resultsPerPage=${pageSize}`;

      const res = await resilientFetch(baseUrl, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) {
        return {
          items: [],
          totalResults: 0,
          status: {
            source: 'NVD',
            state: 'cors_fallback',
            count: 0,
            detail: `NVD HTTP ${res.status} — using cached/bundled snapshot`,
          },
        };
      }
      let data = (await res.json()) as NvdCveResponse;
      const totalResults = data.totalResults ?? (data.vulnerabilities?.length || 0);

      // NVD keyword search returns oldest CVEs first — jump to the newest tail
      if (!isDirectCve && totalResults > pageSize) {
        const tailStart = Math.max(0, totalResults - pageSize);
        const tailRes = await resilientFetch(`${baseUrl}&startIndex=${tailStart}`, {
          method: 'GET',
          headers: { Accept: 'application/json' },
        });
        if (tailRes.ok) {
          data = (await tailRes.json()) as NvdCveResponse;
        }
      }

      const items = mapNvdResponseToRadar(data, kevMap);
      return {
        items,
        totalResults,
        status: {
          source: 'NVD',
          state: 'live',
          count: items.length,
          detail: `Live NIST NVD 2.0 (${items.length} newest of ${totalResults.toLocaleString()})`,
        },
      };
    }

    // Live hourly/daily feed: query last 24h published CVEs and jump to the newest tail
    const fmt = (d: Date) => d.toISOString().replace(/\.\d{3}Z$/, '.000Z');
    const buildWindowUrl = (hoursBack: number, resultsPerPage: number, startIndex?: number) => {
      const end = new Date();
      const start = new Date(Date.now() - hoursBack * 3600 * 1000);
      const base = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${encodeURIComponent(fmt(start))}&pubEndDate=${encodeURIComponent(fmt(end))}&resultsPerPage=${resultsPerPage}`;
      return typeof startIndex === 'number' && startIndex > 0
        ? `${base}&startIndex=${startIndex}`
        : base;
    };

    const pageSize = 25;
    let windowHours = 24;
    let res = await resilientFetch(buildWindowUrl(windowHours, pageSize), {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });

    if (!res.ok) {
      return {
        items: [],
        totalResults: 0,
        status: {
          source: 'NVD',
          state: 'cors_fallback',
          count: 0,
          detail: `NVD HTTP ${res.status} — using cached/bundled snapshot`,
        },
      };
    }

    let data = (await res.json()) as NvdCveResponse;
    let totalResults = data.totalResults ?? (data.vulnerabilities?.length || 0);

    // If last 24h had zero entries (rare holiday/weekend lull), widen to 72h
    if (totalResults === 0) {
      windowHours = 72;
      res = await resilientFetch(buildWindowUrl(windowHours, pageSize), {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (res.ok) {
        data = (await res.json()) as NvdCveResponse;
        totalResults = data.totalResults ?? (data.vulnerabilities?.length || 0);
      }
    }

    // Jump to the newest tail so we get the latest CVEs from the past hour, not 24h ago
    if (totalResults > pageSize) {
      const tailStart = Math.max(0, totalResults - pageSize);
      const tailRes = await resilientFetch(buildWindowUrl(windowHours, pageSize, tailStart), {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (tailRes.ok) {
        data = (await tailRes.json()) as NvdCveResponse;
      }
    }

    const items = mapNvdResponseToRadar(data, kevMap);
    return {
      items,
      totalResults,
      status: {
        source: 'NVD',
        state: items.length > 0 ? 'live' : 'cors_fallback',
        count: items.length,
        detail: `Live NIST NVD 2.0: newest ${items.length} of ${totalResults.toLocaleString()} published in last ${windowHours}h`,
      },
    };
  } catch (err) {
    if (err instanceof AirGapBlockedError) throw err;
    return {
      items: [],
      totalResults: 0,
      status: {
        source: 'NVD',
        state: 'cors_fallback',
        count: 0,
        detail: 'NVD rate-limit/network fallback — serving cached snapshot',
      },
    };
  }
}

/**
 * Fetches live CISA KEV via CISA's official CORS-enabled GitHub repository mirror first
 * (raw.githubusercontent.com/cisagov/kev-data), falling back to cisa.gov and bundled snapshot.
 */
async function fetchCisaKevLive(
  fallbackCatalog: CisaKevCatalog
): Promise<{ catalog: CisaKevCatalog; status: SourceFetchStatus }> {
  const endpoints = [
    'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
    'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
  ];

  for (const url of endpoints) {
    try {
      const res = await resilientFetch(url, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (!res.ok) continue;
      const liveCatalog = (await res.json()) as CisaKevCatalog;
      if (Array.isArray(liveCatalog?.vulnerabilities) && liveCatalog.vulnerabilities.length > 0) {
        return {
          catalog: liveCatalog,
          status: {
            source: 'CISA_KEV',
            state: 'live',
            count: liveCatalog.vulnerabilities.length,
            detail: `Live CISA KEV v${liveCatalog.catalogVersion} (${liveCatalog.vulnerabilities.length.toLocaleString()} exploited CVEs)`,
          },
        };
      }
    } catch (err) {
      if (err instanceof AirGapBlockedError) throw err;
    }
  }

  return {
    catalog: fallbackCatalog,
    status: {
      source: 'CISA_KEV',
      state: 'cors_fallback',
      count: fallbackCatalog.vulnerabilities.length,
      detail: `Offline fallback -> local CISA KEV v${fallbackCatalog.catalogVersion}`,
    },
  };
}

/**
 * Enriches CVE-based radar items with live daily exploit probability scores from FIRST.org EPSS.
 */
async function enrichWithLiveEpss(items: RadarVulnerability[]): Promise<RadarVulnerability[]> {
  const cveIds = Array.from(
    new Set(
      items
        .map((i) => i.cveId.toUpperCase())
        .filter((id) => /^CVE-\d{4}-\d{4,}$/.test(id))
    )
  ).slice(0, 50);

  if (cveIds.length === 0) return items;

  try {
    const res = await resilientFetch(
      `https://api.first.org/data/v1/epss?cve=${encodeURIComponent(cveIds.join(','))}`,
      { method: 'GET', headers: { Accept: 'application/json' } }
    );
    if (!res.ok) return items;
    const json = (await res.json()) as {
      data?: Array<{ cve?: string; epss?: string; percentile?: string }>;
    };
    const scoreMap = new Map<string, { epssScore: number; epssPercentile: number }>();
    for (const row of json.data || []) {
      const id = row.cve?.toUpperCase();
      const score = Number(row.epss);
      const pct = Number(row.percentile);
      if (id && Number.isFinite(score) && Number.isFinite(pct)) {
        scoreMap.set(id, {
          epssScore: Number(score.toFixed(4)),
          epssPercentile: Number((pct * 100).toFixed(1)),
        });
      }
    }
    if (scoreMap.size === 0) return items;
    return items.map((item) => {
      const live = scoreMap.get(item.cveId.toUpperCase());
      return live ? { ...item, epssScore: live.epssScore, epssPercentile: live.epssPercentile } : item;
    });
  } catch {
    return items;
  }
}

/**
 * On-demand live global lookup for ANY framework keyword (e.g. "spring", "jackson", "next"),
 * exact package coordinate (e.g. "org.springframework:spring-webmvc"), or CVE/GHSA ID.
 * Queries live OSV.dev + GitHub Advisories (GHSA) + NIST NVD 2.0 in parallel.
 */
export async function searchGlobalThreatsLive(params: {
  query: string;
  ecosystem?: RadarEcosystem | 'ALL';
  networkMode: NetworkMode;
  customKevCatalog?: CisaKevCatalog | null;
}): Promise<LiveGlobalSearchResult> {
  const trimmed = params.query.trim();
  const activeKev = params.customKevCatalog || BUNDLED_CISA_KEV_CATALOG;
  const kevMap = new Map<string, CisaKevEntry>(
    activeKev.vulnerabilities.map((e) => [e.cveID.toUpperCase(), e])
  );

  if (!trimmed) {
    return {
      query: '',
      items: [],
      totalOsvMatches: 0,
      totalNvdMatches: 0,
      summary: 'Enter a package, framework (e.g. spring), or CVE ID to search live feeds.',
    };
  }

  if (params.networkMode === 'AIR_GAPPED') {
    const q = trimmed.toLowerCase();
    const localMatches = buildBundledRadarSnapshot().filter((item) =>
      [item.cveId, item.advisoryId, item.packageName, item.title, item.summary, item.ecosystem]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
    return {
      query: trimmed,
      items: localMatches,
      totalOsvMatches: localMatches.length,
      totalNvdMatches: 0,
      summary: `Air-Gap Mode: ${localMatches.length} offline snapshot match${localMatches.length === 1 ? '' : 'es'} for "${trimmed}". Switch to Live Mode to query GHSA, OSV.dev & NIST NVD globally.`,
    };
  }

  const lower = trimmed.toLowerCase();
  const isDirectId = /^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+|GO-\d{4}-\d+|RUSTSEC-\d{4}-\d+)$/i.test(
    trimmed
  );

  // 1. Live OSV search
  const osvPromise = (async (): Promise<{ items: RadarVulnerability[]; total: number }> => {
    try {
      if (isDirectId) {
        const res = await resilientFetch(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(trimmed.toUpperCase())}`,
          { method: 'GET' }
        );
        if (!res.ok) return { items: [], total: 0 };
        const adv = (await res.json()) as OsvAdvisory;
        return {
          items: [mapOsvAdvisoryToRadar(adv, 'Maven', trimmed.toUpperCase(), kevMap)],
          total: 1,
        };
      }

      const targets: Array<{
        osvEcosystem: OsvNativeEcosystem;
        radarEcosystem: RadarEcosystem;
        name: string;
      }> = [];
      const seen = new Set<string>();
      const pushTarget = (
        osvEcosystem: OsvNativeEcosystem,
        name: string,
        radarEcosystem: RadarEcosystem = osvEcosystem
      ) => {
        const key = `${osvEcosystem}::${name.toLowerCase()}`;
        if (seen.has(key)) return;
        seen.add(key);
        targets.push({ osvEcosystem, radarEcosystem, name });
      };

      for (const [kw, pkgs] of Object.entries(KEYWORD_TO_OSV_PACKAGES)) {
        if (lower === kw || lower.includes(kw) || kw.includes(lower)) {
          pkgs.forEach((p) => pushTarget(p.ecosystem, p.name, p.radarEcosystem || p.ecosystem));
        }
      }

      if (trimmed.includes(':')) {
        pushTarget('Maven', trimmed, isCloudIacText(trimmed) ? 'Cloud / IaC' : 'Maven');
      } else if (params.ecosystem && params.ecosystem !== 'ALL') {
        if (params.ecosystem === 'Cloud / IaC') {
          CLOUD_IAC_OSV_TARGETS.filter((t) => t.name.toLowerCase().includes(lower)).forEach((t) =>
            pushTarget(t.osvEcosystem, t.name, 'Cloud / IaC')
          );
          if (targets.length === 0) {
            pushTarget('Go', trimmed, 'Cloud / IaC');
            pushTarget('npm', trimmed, 'Cloud / IaC');
            pushTarget('PyPI', trimmed, 'Cloud / IaC');
            pushTarget('NuGet', trimmed, 'Cloud / IaC');
          }
        } else {
          pushTarget(params.ecosystem, trimmed);
        }
      } else if (targets.length === 0) {
        pushTarget('npm', trimmed);
        pushTarget('PyPI', trimmed);
        pushTarget('Go', trimmed);
        pushTarget('crates.io', trimmed);
        pushTarget('NuGet', trimmed);
      }

      if (targets.length === 0) return { items: [], total: 0 };

      const batchRes = await resilientFetch('https://api.osv.dev/v1/querybatch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: targets.slice(0, 10).map((t) => ({
            package: { name: t.name, ecosystem: t.osvEcosystem },
          })),
        }),
      });
      if (!batchRes.ok) return { items: [], total: 0 };

      const batchJson = (await batchRes.json()) as {
        results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
      };

      const candidates = new Map<
        string,
        { id: string; modified: string; eco: RadarEcosystem; osvEco: OsvNativeEcosystem; pkg: string }
      >();
      (batchJson.results || []).forEach((entry, idx) => {
        const target = targets[idx];
        if (!target || !Array.isArray(entry.vulns)) return;
        for (const v of entry.vulns) {
          if (!v?.id) continue;
          const mod = v.modified || '';
          const prev = candidates.get(v.id);
          if (!prev || mod > prev.modified) {
            candidates.set(v.id, {
              id: v.id,
              modified: mod,
              eco: target.radarEcosystem,
              osvEco: target.osvEcosystem,
              pkg: target.name,
            });
          }
        }
      });

      const newest = Array.from(candidates.values())
        .sort((a, b) => b.modified.localeCompare(a.modified))
        .slice(0, 24);

      const items: RadarVulnerability[] = [];
      const settled = await mapWithConcurrency(newest, 8, async (c) => {
        const r = await resilientFetch(
          `https://api.osv.dev/v1/vulns/${encodeURIComponent(c.id)}`,
          { method: 'GET' }
        );
        if (!r.ok) return null;
        const adv = (await r.json()) as OsvAdvisory;
        return mapOsvAdvisoryToRadar(adv, c.osvEco, c.pkg, kevMap, c.eco);
      });
      for (const s of settled) {
        if (s.status === 'fulfilled' && s.value) items.push(s.value);
      }

      return { items, total: candidates.size };
    } catch (err) {
      if (err instanceof AirGapBlockedError) throw err;
      return { items: [], total: 0 };
    }
  })();

  // 2. Live GHSA + NVD 2.0 lookups in parallel
  const [osvResult, ghsaResult, nvdResult] = await Promise.all([
    osvPromise,
    fetchGhsaLiveFeed(kevMap, trimmed),
    fetchNvd2Feed(kevMap, trimmed),
  ]);

  const deduped = deduplicateRadarItems([
    ...ghsaResult.items,
    ...osvResult.items,
    ...nvdResult.items,
  ]);
  const enriched = await enrichWithLiveEpss(deduped);

  const parts: string[] = [];
  if (ghsaResult.items.length > 0) parts.push(`${ghsaResult.items.length} in GHSA`);
  if (osvResult.total > 0) parts.push(`${osvResult.total.toLocaleString()} in OSV.dev`);
  if (nvdResult.totalResults > 0) parts.push(`${nvdResult.totalResults.toLocaleString()} in NVD`);

  const summary =
    enriched.length > 0
      ? `Live global search for "${trimmed}": showing ${enriched.length} newest advisories (${parts.join(' · ') || 'live feeds'}).`
      : `No live GHSA, OSV, or NVD advisories matched "${trimmed}". Try a package name (e.g. org.springframework:spring-webmvc, axios, django) or CVE ID.`;

  return {
    query: trimmed,
    items: enriched,
    totalOsvMatches: osvResult.total + ghsaResult.items.length,
    totalNvdMatches: nvdResult.totalResults,
    summary,
  };
}

export async function syncGlobalThreatRadar(params: {
  source: IntelligenceSource;
  networkMode: NetworkMode;
  ecosystems: RadarEcosystem[];
  repoPackages?: ParsedPackage[];
  customKevCatalog?: CisaKevCatalog | null;
}): Promise<RadarSyncResult> {
  const activeFallbackKev = params.customKevCatalog || BUNDLED_CISA_KEV_CATALOG;
  const bundled = buildBundledRadarSnapshot();
  const cached = await loadRadarFeedFromDb();

  if (params.networkMode === 'AIR_GAPPED') {
    const merged = deduplicateRadarItems([...(cached?.items || []), ...bundled]);
    return {
      items: merged,
      syncedAt: cached?.syncedAt || new Date().toISOString(),
      statuses: [
        {
          source: 'GHSA',
          state: 'offline',
          count: merged.filter((i) => i.source === 'GHSA').length,
          detail: 'Air-Gapped: local cache + bundled snapshot',
        },
        {
          source: 'OSV',
          state: 'offline',
          count: merged.filter((i) => i.source === 'OSV').length,
          detail: 'Air-Gapped: local cache + bundled snapshot',
        },
        {
          source: 'NVD',
          state: 'offline',
          count: merged.filter((i) => i.source === 'NVD').length,
          detail: 'Air-Gapped: local cache + bundled snapshot',
        },
        {
          source: 'CISA_KEV',
          state: 'offline',
          count: activeFallbackKev.vulnerabilities.length,
          detail: `Air-Gapped: CISA KEV v${activeFallbackKev.catalogVersion}`,
        },
      ],
    };
  }

  // Run all requested public live feeds in parallel for fast hourly/real-time updates
  const initialKevMap = new Map<string, CisaKevEntry>(
    activeFallbackKev.vulnerabilities.map((entry) => [entry.cveID.toUpperCase(), entry])
  );

  const needKev = params.source === 'UNIFIED' || params.source === 'CISA_KEV';
  const needGhsa = params.source === 'UNIFIED' || params.source === 'GHSA';
  const needOsv = params.source === 'UNIFIED' || params.source === 'OSV';
  const needNvd = params.source === 'UNIFIED' || params.source === 'NVD';

  const [kevRes, ghsaRes, osvRes, nvdRes] = await Promise.all([
    needKev ? fetchCisaKevLive(activeFallbackKev) : Promise.resolve(null),
    needGhsa ? fetchGhsaLiveFeed(initialKevMap) : Promise.resolve(null),
    needOsv
      ? fetchOsvLiveWatchlistFeed(
          params.ecosystems.length > 0 ? params.ecosystems : ['Maven', 'npm', 'PyPI'],
          initialKevMap,
          params.repoPackages || []
        )
      : Promise.resolve(null),
    needNvd ? fetchNvd2Feed(initialKevMap) : Promise.resolve(null),
  ]);

  const effectiveKevCatalog = kevRes?.catalog || activeFallbackKev;
  const liveKevMap = new Map<string, CisaKevEntry>(
    effectiveKevCatalog.vulnerabilities.map((entry) => [entry.cveID.toUpperCase(), entry])
  );

  const statuses: SourceFetchStatus[] = [];
  const liveItems: RadarVulnerability[] = [];

  if (ghsaRes) {
    liveItems.push(...ghsaRes.items);
    statuses.push(ghsaRes.status);
  }
  if (nvdRes) {
    liveItems.push(...nvdRes.items);
    statuses.push(nvdRes.status);
  }
  if (osvRes) {
    liveItems.push(...osvRes.items);
    statuses.push(osvRes.status);
  }
  if (kevRes) {
    statuses.push(kevRes.status);
  }

  // Attach any newly discovered live CISA KEV flags across GHSA / NVD / OSV items
  const kevTaggedLiveItems = liveItems.map((item) => {
    const kevMatch = liveKevMap.get(item.cveId.toUpperCase());
    return kevMatch && !item.kevEntry ? { ...item, kevEntry: kevMatch } : item;
  });

  // Project the 20 newest CISA KEV entries sorted by dateAdded descending
  const sortedKevEntries = [...effectiveKevCatalog.vulnerabilities].sort((a, b) =>
    (b.dateAdded || '').localeCompare(a.dateAdded || '')
  );
  const kevItems: RadarVulnerability[] = sortedKevEntries.slice(0, 20).map((entry) => {
    const cwes = entry.cwes && entry.cwes.length > 0 ? entry.cwes : ['CWE-1035'];
    const mapped = mapCweToOwasp(cwes);
    const eco = inferRadarEcosystemFromText(
      `${entry.vendorProject} ${entry.product} ${entry.shortDescription}`
    );
    const rule = findMatchingRule({ cveId: entry.cveID, cweIds: cwes, ecosystem: eco });
    return {
      id: `kev-radar-${entry.cveID}`,
      cveId: entry.cveID.toUpperCase(),
      advisoryId: entry.cveID.toUpperCase(),
      source: 'CISA_KEV',
      title: entry.vulnerabilityName,
      summary: entry.shortDescription,
      ecosystem: eco,
      packageName: `${entry.vendorProject} ${entry.product}`,
      affectedRange: 'See CISA KEV remediation advisory',
      severity: entry.knownRansomwareCampaignUse === 'Known' ? 'CRITICAL' : 'HIGH',
      cvssScore: entry.knownRansomwareCampaignUse === 'Known' ? 9.8 : 8.6,
      epssScore: 0.93,
      epssPercentile: 99.6,
      cweIds: cwes,
      ...mapped,
      publishedAt: `${entry.dateAdded}T00:00:00.000Z`,
      modifiedAt: `${entry.dateAdded}T00:00:00.000Z`,
      kevEntry: entry,
      references: sanitizeReferences(
        (entry.notes || '')
          .split(';')
          .map((part) => ({ type: 'ADVISORY', url: part.trim() }))
      ),
      matchedRuleId: rule?.id,
    };
  });

  const sourceFilteredBundled =
    params.source === 'UNIFIED'
      ? bundled
      : params.source === 'CISA_KEV'
      ? bundled.filter((b) => Boolean(b.kevEntry))
      : params.source === 'GHSA'
      ? []
      : bundled.filter((b) => b.source === params.source);

  const sourceFilteredKev = needKev ? kevItems : [];
  const hasLiveData =
    kevTaggedLiveItems.length > 0 || kevRes?.status.state === 'live';

  // Only fall back to bundled historical advisories if every live source returned 0 records
  const fallbackBundled = hasLiveData ? [] : sourceFilteredBundled;

  const deduped = deduplicateRadarItems([
    ...kevTaggedLiveItems,
    ...sourceFilteredKev,
    ...fallbackBundled,
  ]);
  const enriched = await enrichWithLiveEpss(deduped);

  const syncedAt = new Date().toISOString();
  await saveRadarFeedToDb(enriched, syncedAt);

  return {
    items: enriched,
    syncedAt,
    statuses,
  };
}

function deduplicateRadarItems(items: RadarVulnerability[]): RadarVulnerability[] {
  const seen = new Map<string, RadarVulnerability>();
  for (const item of items) {
    const key = `${item.cveId.toUpperCase()}::${item.ecosystem.toLowerCase()}::${item.packageName.toLowerCase()}`;
    if (!seen.has(key)) {
      seen.set(key, item);
    } else {
      const existing = seen.get(key)!;
      const mergedKev = existing.kevEntry || item.kevEntry;
      const mergedFixed = existing.fixedVersion || item.fixedVersion;
      const newerModified =
        item.modifiedAt > existing.modifiedAt ? item.modifiedAt : existing.modifiedAt;
      seen.set(key, {
        ...existing,
        kevEntry: mergedKev,
        fixedVersion: mergedFixed,
        modifiedAt: newerModified,
      });
    }
  }

  // Sort newest-published / newest-updated first so hourly live CVEs surface immediately at the top
  return Array.from(seen.values()).sort((a, b) => {
    const modDiff = b.modifiedAt.localeCompare(a.modifiedAt);
    if (modDiff !== 0) return modDiff;
    const pubDiff = b.publishedAt.localeCompare(a.publishedAt);
    if (pubDiff !== 0) return pubDiff;
    return b.cvssScore - a.cvssScore;
  });
}
