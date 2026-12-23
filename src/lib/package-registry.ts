import { mapWithConcurrency, resilientFetch } from '@/src/lib/http-resilience';
import { AirGapBlockedError } from '@/src/lib/network-guard';
import { sanitizeExternalUrl } from '@/src/lib/sanitize';
import { compareVersions } from '@/src/lib/semver';
import type { Ecosystem, NetworkMode, ParsedPackage } from '@/src/types/vulnlens';

export type RegistryEcosystem = 'Maven' | 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'NuGet';

export const REGISTRY_ECOSYSTEMS: readonly RegistryEcosystem[] = [
  'Maven',
  'npm',
  'PyPI',
  'Go',
  'crates.io',
  'NuGet',
];

const DEPS_DEV_SYSTEM: Readonly<Record<RegistryEcosystem, string>> = {
  Maven: 'maven',
  npm: 'npm',
  PyPI: 'pypi',
  Go: 'go',
  'crates.io': 'cargo',
  NuGet: 'nuget',
};

export interface PackageReleaseEntry {
  readonly version: string;
  readonly publishedAt?: string;
  readonly isDefault: boolean;
  readonly isDeprecated: boolean;
  readonly isPrerelease: boolean;
}

export interface PackageInstallSnippet {
  readonly label: string;
  readonly code: string;
}

export interface PackageAdvisorResult {
  readonly ecosystem: RegistryEcosystem;
  readonly packageName: string;
  readonly purl: string;
  readonly latestVersion: string;
  readonly latestPublishedAt?: string;
  readonly isDeprecated: boolean;
  readonly deprecatedReason?: string;
  readonly licenses: string[];
  readonly totalVersions: number;
  readonly recentVersions: PackageReleaseEntry[];
  readonly latestVulnCount: number;
  readonly latestVulnIds: string[];
  readonly historicalVulnCount: number;
  readonly safetyVerdict: 'SAFE_LATEST' | 'HAS_ADVISORIES' | 'UNVERIFIED_OFFLINE';
  readonly links: Array<{ label: string; url: string }>;
  readonly registries: string[];
  readonly snippets: PackageInstallSnippet[];
  readonly repoCurrentVersion?: string;
  readonly upgradeType?: 'UP_TO_DATE' | 'PATCH' | 'MINOR' | 'MAJOR' | 'UNKNOWN';
  readonly source: 'DEPS_DEV_LIVE' | 'OFFLINE_CATALOG';
}

export interface RepoPackageUpgradeRow {
  readonly packageName: string;
  readonly ecosystem: RegistryEcosystem;
  readonly currentVersion: string;
  readonly latestVersion: string | null;
  readonly latestPublishedAt?: string;
  readonly upgradeType: 'UP_TO_DATE' | 'PATCH' | 'MINOR' | 'MAJOR' | 'UNKNOWN';
  readonly sourceFile: string;
  readonly hasActiveFinding: boolean;
  readonly snippet: string;
}

interface DepsDevPackageResponse {
  packageKey?: { system?: string; name?: string };
  purl?: string;
  versions?: Array<{
    versionKey?: { system?: string; name?: string; version?: string };
    publishedAt?: string;
    isDefault?: boolean;
    isDeprecated?: boolean;
    deprecatedReason?: string;
  }>;
}

interface DepsDevVersionDetailResponse {
  licenses?: string[];
  advisoryKeys?: Array<{ id?: string }>;
  links?: Array<{ label?: string; url?: string }>;
  registries?: string[];
  isDeprecated?: boolean;
  deprecatedReason?: string;
  publishedAt?: string;
}

/**
 * Common developer aliases so searching "spring", "spring-boot", "jackson", "log4j", "django", etc.
 * resolves immediately to exact registry coordinates without needing to remember Maven groupIds.
 */
export const LIBRARY_QUICK_ALIASES: Readonly<
  Record<string, { readonly ecosystem: RegistryEcosystem; readonly name: string; readonly fallbackLatest: string; readonly license: string }>
> = {
  spring: {
    ecosystem: 'Maven',
    name: 'org.springframework:spring-webmvc',
    fallbackLatest: '6.2.7',
    license: 'Apache-2.0',
  },
  'spring-webmvc': {
    ecosystem: 'Maven',
    name: 'org.springframework:spring-webmvc',
    fallbackLatest: '6.2.7',
    license: 'Apache-2.0',
  },
  'spring-web': {
    ecosystem: 'Maven',
    name: 'org.springframework:spring-web',
    fallbackLatest: '6.2.7',
    license: 'Apache-2.0',
  },
  'spring-boot': {
    ecosystem: 'Maven',
    name: 'org.springframework.boot:spring-boot-starter-web',
    fallbackLatest: '3.4.5',
    license: 'Apache-2.0',
  },
  'spring-security': {
    ecosystem: 'Maven',
    name: 'org.springframework.security:spring-security-core',
    fallbackLatest: '6.4.5',
    license: 'Apache-2.0',
  },
  jackson: {
    ecosystem: 'Maven',
    name: 'com.fasterxml.jackson.core:jackson-databind',
    fallbackLatest: '2.19.0',
    license: 'Apache-2.0',
  },
  'jackson-databind': {
    ecosystem: 'Maven',
    name: 'com.fasterxml.jackson.core:jackson-databind',
    fallbackLatest: '2.19.0',
    license: 'Apache-2.0',
  },
  log4j: {
    ecosystem: 'Maven',
    name: 'org.apache.logging.log4j:log4j-core',
    fallbackLatest: '2.24.3',
    license: 'Apache-2.0',
  },
  'log4j-core': {
    ecosystem: 'Maven',
    name: 'org.apache.logging.log4j:log4j-core',
    fallbackLatest: '2.24.3',
    license: 'Apache-2.0',
  },
  tomcat: {
    ecosystem: 'Maven',
    name: 'org.apache.tomcat.embed:tomcat-embed-core',
    fallbackLatest: '11.0.6',
    license: 'Apache-2.0',
  },
  netty: {
    ecosystem: 'Maven',
    name: 'io.netty:netty-codec-http',
    fallbackLatest: '4.1.121.Final',
    license: 'Apache-2.0',
  },
  express: {
    ecosystem: 'npm',
    name: 'express',
    fallbackLatest: '5.1.0',
    license: 'MIT',
  },
  next: {
    ecosystem: 'npm',
    name: 'next',
    fallbackLatest: '15.3.2',
    license: 'MIT',
  },
  'next.js': {
    ecosystem: 'npm',
    name: 'next',
    fallbackLatest: '15.3.2',
    license: 'MIT',
  },
  react: {
    ecosystem: 'npm',
    name: 'react',
    fallbackLatest: '19.1.0',
    license: 'MIT',
  },
  axios: {
    ecosystem: 'npm',
    name: 'axios',
    fallbackLatest: '1.9.0',
    license: 'MIT',
  },
  vite: {
    ecosystem: 'npm',
    name: 'vite',
    fallbackLatest: '6.3.5',
    license: 'MIT',
  },
  lodash: {
    ecosystem: 'npm',
    name: 'lodash',
    fallbackLatest: '4.17.21',
    license: 'MIT',
  },
  jsonwebtoken: {
    ecosystem: 'npm',
    name: 'jsonwebtoken',
    fallbackLatest: '9.0.2',
    license: 'MIT',
  },
  django: {
    ecosystem: 'PyPI',
    name: 'django',
    fallbackLatest: '5.2.1',
    license: 'BSD-3-Clause',
  },
  fastapi: {
    ecosystem: 'PyPI',
    name: 'fastapi',
    fallbackLatest: '0.115.12',
    license: 'MIT',
  },
  flask: {
    ecosystem: 'PyPI',
    name: 'flask',
    fallbackLatest: '3.1.1',
    license: 'BSD-3-Clause',
  },
  requests: {
    ecosystem: 'PyPI',
    name: 'requests',
    fallbackLatest: '2.32.3',
    license: 'Apache-2.0',
  },
  cryptography: {
    ecosystem: 'PyPI',
    name: 'cryptography',
    fallbackLatest: '44.0.3',
    license: 'Apache-2.0',
  },
  gin: {
    ecosystem: 'Go',
    name: 'github.com/gin-gonic/gin',
    fallbackLatest: 'v1.10.0',
    license: 'MIT',
  },
  serde: {
    ecosystem: 'crates.io',
    name: 'serde',
    fallbackLatest: '1.0.219',
    license: 'MIT OR Apache-2.0',
  },
  tokio: {
    ecosystem: 'crates.io',
    name: 'tokio',
    fallbackLatest: '1.45.0',
    license: 'MIT',
  },
  newtonsoft: {
    ecosystem: 'NuGet',
    name: 'Newtonsoft.Json',
    fallbackLatest: '13.0.3',
    license: 'MIT',
  },
  vault: {
    ecosystem: 'Go',
    name: 'github.com/hashicorp/vault',
    fallbackLatest: 'v1.20.1',
    license: 'BSL-1.1',
  },
  'hashicorp-vault': {
    ecosystem: 'Go',
    name: 'github.com/hashicorp/vault',
    fallbackLatest: 'v1.20.1',
    license: 'BSL-1.1',
  },
  consul: {
    ecosystem: 'Go',
    name: 'github.com/hashicorp/consul',
    fallbackLatest: 'v1.20.2',
    license: 'BSL-1.1',
  },
  nomad: {
    ecosystem: 'Go',
    name: 'github.com/hashicorp/nomad',
    fallbackLatest: 'v1.9.5',
    license: 'BSL-1.1',
  },
  helm: {
    ecosystem: 'Go',
    name: 'helm.sh/helm/v3',
    fallbackLatest: 'v3.17.3',
    license: 'Apache-2.0',
  },
  'azure-identity': {
    ecosystem: 'PyPI',
    name: 'azure-identity',
    fallbackLatest: '1.21.0',
    license: 'MIT',
  },
  '@azure/identity': {
    ecosystem: 'npm',
    name: '@azure/identity',
    fallbackLatest: '4.9.0',
    license: 'MIT',
  },
  'azure.identity': {
    ecosystem: 'NuGet',
    name: 'Azure.Identity',
    fallbackLatest: '1.13.2',
    license: 'MIT',
  },
  boto3: {
    ecosystem: 'PyPI',
    name: 'boto3',
    fallbackLatest: '1.38.0',
    license: 'Apache-2.0',
  },
  'aws-sdk': {
    ecosystem: 'npm',
    name: '@aws-sdk/client-s3',
    fallbackLatest: '3.799.0',
    license: 'Apache-2.0',
  },
};

export const POPULAR_LIBRARY_CHIPS: ReadonlyArray<{
  readonly label: string;
  readonly query: string;
  readonly ecosystem: RegistryEcosystem;
}> = [
  { label: 'hashicorp/vault', query: 'github.com/hashicorp/vault', ecosystem: 'Go' },
  { label: '@azure/identity', query: '@azure/identity', ecosystem: 'npm' },
  { label: 'Azure.Identity', query: 'Azure.Identity', ecosystem: 'NuGet' },
  { label: 'boto3', query: 'boto3', ecosystem: 'PyPI' },
  { label: 'helm', query: 'helm.sh/helm/v3', ecosystem: 'Go' },
  { label: 'spring-webmvc', query: 'org.springframework:spring-webmvc', ecosystem: 'Maven' },
  { label: 'spring-boot', query: 'org.springframework.boot:spring-boot-starter-web', ecosystem: 'Maven' },
  { label: 'next', query: 'next', ecosystem: 'npm' },
  { label: 'express', query: 'express', ecosystem: 'npm' },
  { label: 'django', query: 'django', ecosystem: 'PyPI' },
];

export function isRegistryEcosystem(eco: Ecosystem | string): eco is RegistryEcosystem {
  return (REGISTRY_ECOSYSTEMS as readonly string[]).includes(eco);
}

function isPrereleaseVersion(ver: string): boolean {
  return /(alpha|beta|rc|m\d+|snapshot|dev|preview|canary|nightly|pre)/i.test(ver);
}

export function classifyUpgrade(
  currentVersion: string | undefined,
  latestVersion: string | null | undefined
): 'UP_TO_DATE' | 'PATCH' | 'MINOR' | 'MAJOR' | 'UNKNOWN' {
  if (!currentVersion || !latestVersion) return 'UNKNOWN';
  const cleanCur = currentVersion.replace(/^[v^~>=<\s]+/, '').trim();
  const cleanLat = latestVersion.replace(/^[v^~>=<\s]+/, '').trim();
  if (!cleanCur || !cleanLat) return 'UNKNOWN';
  if (cleanCur.toLowerCase() === cleanLat.toLowerCase()) return 'UP_TO_DATE';

  const cmp = compareVersions(cleanCur, cleanLat);
  if (cmp >= 0) return 'UP_TO_DATE';

  const curParts = cleanCur.split('.').map((p) => Number.parseInt(p, 10));
  const latParts = cleanLat.split('.').map((p) => Number.parseInt(p, 10));
  if (Number.isFinite(curParts[0]) && Number.isFinite(latParts[0]) && latParts[0] > curParts[0]) {
    return 'MAJOR';
  }
  if (Number.isFinite(curParts[1]) && Number.isFinite(latParts[1]) && latParts[1] > curParts[1]) {
    return 'MINOR';
  }
  return 'PATCH';
}

export function buildInstallSnippets(
  ecosystem: RegistryEcosystem,
  packageName: string,
  version: string
): PackageInstallSnippet[] {
  if (ecosystem === 'Maven') {
    const [groupId, artifactId] = packageName.includes(':')
      ? packageName.split(':')
      : ['group.id', packageName];
    return [
      {
        label: 'Maven (pom.xml)',
        code: `<dependency>\n  <groupId>${groupId}</groupId>\n  <artifactId>${artifactId}</artifactId>\n  <version>${version}</version>\n</dependency>`,
      },
      {
        label: 'Gradle (Kotlin / Groovy)',
        code: `implementation("${groupId}:${artifactId}:${version}")`,
      },
    ];
  }
  if (ecosystem === 'npm') {
    return [
      { label: 'npm install', code: `npm install ${packageName}@${version}` },
      { label: 'package.json', code: `"${packageName}": "^${version}"` },
    ];
  }
  if (ecosystem === 'PyPI') {
    return [
      { label: 'pip install', code: `pip install "${packageName}==${version}"` },
      { label: 'requirements.txt', code: `${packageName}==${version}` },
    ];
  }
  if (ecosystem === 'Go') {
    const v = version.startsWith('v') ? version : `v${version}`;
    return [{ label: 'go get', code: `go get ${packageName}@${v}` }];
  }
  if (ecosystem === 'crates.io') {
    return [
      { label: 'cargo add', code: `cargo add ${packageName}@${version}` },
      { label: 'Cargo.toml', code: `${packageName} = "${version}"` },
    ];
  }
  return [
    { label: 'dotnet CLI', code: `dotnet add package ${packageName} --version ${version}` },
  ];
}

function buildCompactSnippet(
  ecosystem: RegistryEcosystem,
  packageName: string,
  version: string
): string {
  if (ecosystem === 'Maven') return `${packageName}:${version}`;
  if (ecosystem === 'npm') return `npm i ${packageName}@${version}`;
  if (ecosystem === 'PyPI') return `${packageName}==${version}`;
  if (ecosystem === 'Go') return `go get ${packageName}@${version.startsWith('v') ? version : `v${version}`}`;
  if (ecosystem === 'crates.io') return `cargo add ${packageName}@${version}`;
  return `dotnet add package ${packageName} --version ${version}`;
}

export function resolvePackageTarget(
  rawQuery: string,
  selectedEcosystem: RegistryEcosystem | 'AUTO'
): { ecosystem: RegistryEcosystem; name: string } {
  const trimmed = rawQuery.trim();
  const lower = trimmed.toLowerCase();

  // Exact alias match first when AUTO or matching ecosystem
  const alias = LIBRARY_QUICK_ALIASES[lower];
  if (alias && (selectedEcosystem === 'AUTO' || selectedEcosystem === alias.ecosystem)) {
    return { ecosystem: alias.ecosystem, name: alias.name };
  }

  if (selectedEcosystem !== 'AUTO') {
    return { ecosystem: selectedEcosystem, name: trimmed };
  }

  // Heuristic ecosystem detection for AUTO
  if (trimmed.includes(':')) {
    return { ecosystem: 'Maven', name: trimmed };
  }
  if (
    trimmed.startsWith('github.com/') ||
    trimmed.startsWith('golang.org/') ||
    trimmed.startsWith('k8s.io/') ||
    trimmed.startsWith('helm.sh/')
  ) {
    return { ecosystem: 'Go', name: trimmed };
  }
  if (trimmed.startsWith('@') && trimmed.includes('/')) {
    return { ecosystem: 'npm', name: trimmed };
  }
  if (/^[A-Z][A-Za-z0-9]+(\.[A-Z][A-Za-z0-9]+)+$/.test(trimmed)) {
    return { ecosystem: 'NuGet', name: trimmed };
  }

  return { ecosystem: 'npm', name: trimmed };
}

function findRepoVersion(
  packages: ParsedPackage[],
  packageName: string
): string | undefined {
  const targetLower = packageName.toLowerCase();
  const targetArtifact = targetLower.includes(':') ? targetLower.split(':')[1] : targetLower;
  const hit = packages.find((p) => {
    const pLower = p.name.toLowerCase();
    const pArtifact = pLower.includes(':') ? pLower.split(':')[1] : pLower;
    return pLower === targetLower || pArtifact === targetArtifact;
  });
  return hit?.version;
}

/**
 * JFrog-style live package lookup: fetches official latest stable version, release history,
 * license, links (via api.deps.dev/v3), AND checks the latest version against OSV.dev for CVEs.
 */
export async function lookupLibraryLatestVersion(params: {
  query: string;
  ecosystem: RegistryEcosystem | 'AUTO';
  networkMode: NetworkMode;
  repoPackages?: ParsedPackage[];
}): Promise<PackageAdvisorResult> {
  const trimmed = params.query.trim();
  if (!trimmed) {
    throw new Error('Enter a library name or coordinate (e.g. spring-webmvc, express, django).');
  }

  const target = resolvePackageTarget(trimmed, params.ecosystem);
  const repoCurrentVersion = findRepoVersion(params.repoPackages || [], target.name);

  if (params.networkMode === 'AIR_GAPPED') {
    const alias =
      LIBRARY_QUICK_ALIASES[trimmed.toLowerCase()] ||
      Object.values(LIBRARY_QUICK_ALIASES).find(
        (a) => a.name.toLowerCase() === target.name.toLowerCase()
      );
    const fallbackVer = alias?.fallbackLatest || 'Offline (Switch to Live Mode)';
    const eco = alias?.ecosystem || target.ecosystem;
    const pkgName = alias?.name || target.name;
    return {
      ecosystem: eco,
      packageName: pkgName,
      purl: `pkg:${DEPS_DEV_SYSTEM[eco]}/${pkgName}@${fallbackVer}`,
      latestVersion: fallbackVer,
      isDeprecated: false,
      licenses: alias ? [alias.license] : [],
      totalVersions: alias ? 1 : 0,
      recentVersions: alias
        ? [{ version: fallbackVer, isDefault: true, isDeprecated: false, isPrerelease: false }]
        : [],
      latestVulnCount: 0,
      latestVulnIds: [],
      historicalVulnCount: 0,
      safetyVerdict: 'UNVERIFIED_OFFLINE',
      links: [],
      registries: [],
      snippets: alias ? buildInstallSnippets(eco, pkgName, fallbackVer) : [],
      repoCurrentVersion,
      upgradeType: alias ? classifyUpgrade(repoCurrentVersion, fallbackVer) : 'UNKNOWN',
      source: 'OFFLINE_CATALOG',
    };
  }

  // Try resolved ecosystem first; if AUTO and 404 on npm, try PyPI -> Maven -> crates.io -> NuGet
  const candidates: Array<{ ecosystem: RegistryEcosystem; name: string }> = [target];
  if (params.ecosystem === 'AUTO' && !trimmed.includes(':') && !trimmed.startsWith('@') && !trimmed.includes('/')) {
    const extras: RegistryEcosystem[] = ['PyPI', 'crates.io', 'NuGet'];
    for (const eco of extras) {
      if (eco !== target.ecosystem) {
        candidates.push({ ecosystem: eco, name: trimmed });
      }
    }
  }

  let matchedEco: RegistryEcosystem | null = null;
  let matchedName = target.name;
  let pkgData: DepsDevPackageResponse | null = null;

  for (const cand of candidates) {
    const sys = DEPS_DEV_SYSTEM[cand.ecosystem];
    const url = `https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(cand.name)}`;
    try {
      const res = await resilientFetch(url, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (res.ok) {
        const json = (await res.json()) as DepsDevPackageResponse;
        if (Array.isArray(json.versions) && json.versions.length > 0) {
          matchedEco = cand.ecosystem;
          matchedName = json.packageKey?.name || cand.name;
          pkgData = json;
          break;
        }
      }
    } catch (err) {
      if (err instanceof AirGapBlockedError) throw err;
    }
  }

  if (!matchedEco || !pkgData || !Array.isArray(pkgData.versions) || pkgData.versions.length === 0) {
    throw new Error(
      `Package "${trimmed}" was not found in Open Source Insights (deps.dev). For Maven packages, use groupId:artifactId (e.g. org.springframework:spring-webmvc) or select the ecosystem.`
    );
  }

  const allVersions: PackageReleaseEntry[] = pkgData.versions
    .filter((v) => Boolean(v.versionKey?.version))
    .map((v) => {
      const ver = v.versionKey!.version!;
      return {
        version: ver,
        publishedAt: v.publishedAt,
        isDefault: Boolean(v.isDefault),
        isDeprecated: Boolean(v.isDeprecated),
        isPrerelease: isPrereleaseVersion(ver),
      };
    });

  // Sort newest published first (falling back to semver compare)
  allVersions.sort((a, b) => {
    if (a.publishedAt && b.publishedAt && a.publishedAt !== b.publishedAt) {
      return b.publishedAt.localeCompare(a.publishedAt);
    }
    return compareVersions(b.version, a.version);
  });

  const defaultEntry =
    allVersions.find((v) => v.isDefault) ||
    allVersions.find((v) => !v.isPrerelease && !v.isDeprecated) ||
    allVersions[0];

  const latestVersion = defaultEntry.version;
  const sys = DEPS_DEV_SYSTEM[matchedEco];

  // Fetch version detail (license, links, registries) + OSV check on latest version + OSV package history in parallel
  const detailPromise = resilientFetch(
    `https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(matchedName)}/versions/${encodeURIComponent(latestVersion)}`,
    { method: 'GET', headers: { Accept: 'application/json' } }
  )
    .then((r) => (r.ok ? (r.json() as Promise<DepsDevVersionDetailResponse>) : null))
    .catch(() => null);

  const osvLatestPromise = resilientFetch('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      version: latestVersion,
      package: { name: matchedName, ecosystem: matchedEco },
    }),
  })
    .then((r) => (r.ok ? (r.json() as Promise<{ vulns?: Array<{ id: string; aliases?: string[] }> }>) : null))
    .catch(() => null);

  const osvAllPromise = resilientFetch('https://api.osv.dev/v1/query', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      package: { name: matchedName, ecosystem: matchedEco },
    }),
  })
    .then((r) => (r.ok ? (r.json() as Promise<{ vulns?: Array<{ id: string }> }>) : null))
    .catch(() => null);

  const [detail, osvLatest, osvAll] = await Promise.all([
    detailPromise,
    osvLatestPromise,
    osvAllPromise,
  ]);

  const latestVulns = osvLatest?.vulns || [];
  const latestVulnIds = latestVulns.map(
    (v) => v.aliases?.find((a) => a.startsWith('CVE-')) || v.id
  );
  const historicalVulnCount = osvAll?.vulns?.length || 0;

  const links: Array<{ label: string; url: string }> = [];
  for (const link of detail?.links || []) {
    const safe = sanitizeExternalUrl(link.url);
    if (safe) {
      links.push({
        label: (link.label || 'LINK').replace(/_/g, ' '),
        url: safe,
      });
    }
  }

  const registries = (detail?.registries || [])
    .map((r) => sanitizeExternalUrl(r))
    .filter((u): u is string => Boolean(u));

  const stableRecent = allVersions.filter((v) => !v.isPrerelease).slice(0, 8);
  const recentVersions = stableRecent.length > 0 ? stableRecent : allVersions.slice(0, 8);

  return {
    ecosystem: matchedEco,
    packageName: matchedName,
    purl: pkgData.purl || `pkg:${sys}/${matchedName}@${latestVersion}`,
    latestVersion,
    latestPublishedAt: detail?.publishedAt || defaultEntry.publishedAt,
    isDeprecated: Boolean(detail?.isDeprecated || defaultEntry.isDeprecated),
    deprecatedReason: detail?.deprecatedReason || undefined,
    licenses: detail?.licenses || [],
    totalVersions: allVersions.length,
    recentVersions,
    latestVulnCount: latestVulnIds.length,
    latestVulnIds,
    historicalVulnCount,
    safetyVerdict: latestVulnIds.length === 0 ? 'SAFE_LATEST' : 'HAS_ADVISORIES',
    links,
    registries,
    snippets: buildInstallSnippets(matchedEco, matchedName, latestVersion),
    repoCurrentVersion: findRepoVersion(params.repoPackages || [], matchedName),
    upgradeType: classifyUpgrade(
      findRepoVersion(params.repoPackages || [], matchedName),
      latestVersion
    ),
    source: 'DEPS_DEV_LIVE',
  };
}

/**
 * Batch-checks latest stable versions for packages in the user's uploaded repo (JFrog-style Upgrade Radar).
 */
export async function checkRepoLatestVersions(params: {
  packages: ParsedPackage[];
  vulnerablePackageNames: Set<string>;
  networkMode: NetworkMode;
}): Promise<RepoPackageUpgradeRow[]> {
  // Deduplicate supported registry packages (prioritize runtime + vulnerable packages first)
  const seen = new Set<string>();
  const supported = params.packages
    .filter((p) => isRegistryEcosystem(p.ecosystem) && Boolean(p.version))
    .sort((a, b) => {
      const aVuln = params.vulnerablePackageNames.has(a.name.toLowerCase()) ? 1 : 0;
      const bVuln = params.vulnerablePackageNames.has(b.name.toLowerCase()) ? 1 : 0;
      if (bVuln !== aVuln) return bVuln - aVuln;
      const aRun = a.scope === 'runtime' ? 1 : 0;
      const bRun = b.scope === 'runtime' ? 1 : 0;
      return bRun - aRun;
    })
    .filter((p) => {
      const key = `${p.ecosystem}::${p.name.toLowerCase()}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .slice(0, 14);

  if (supported.length === 0) return [];

  if (params.networkMode === 'AIR_GAPPED') {
    return supported.map((p) => {
      const eco = p.ecosystem as RegistryEcosystem;
      const alias = Object.values(LIBRARY_QUICK_ALIASES).find(
        (a) => a.name.toLowerCase() === p.name.toLowerCase()
      );
      const latest = alias?.fallbackLatest || null;
      return {
        packageName: p.name,
        ecosystem: eco,
        currentVersion: p.version,
        latestVersion: latest,
        upgradeType: classifyUpgrade(p.version, latest),
        sourceFile: p.sourceFile,
        hasActiveFinding: params.vulnerablePackageNames.has(p.name.toLowerCase()),
        snippet: latest ? buildCompactSnippet(eco, p.name, latest) : 'Switch to Live Mode',
      };
    });
  }

  const rows: RepoPackageUpgradeRow[] = [];
  // Rolling pool of 5 concurrent deps.dev lookups (same ceiling as the old fixed chunks).
  const settled = await mapWithConcurrency(supported, 5, async (p) => {
    const eco = p.ecosystem as RegistryEcosystem;
    const sys = DEPS_DEV_SYSTEM[eco];
    const url = `https://api.deps.dev/v3/systems/${sys}/packages/${encodeURIComponent(p.name)}`;
    const res = await resilientFetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      return {
        packageName: p.name,
        ecosystem: eco,
        currentVersion: p.version,
        latestVersion: null,
        upgradeType: 'UNKNOWN' as const,
        sourceFile: p.sourceFile,
        hasActiveFinding: params.vulnerablePackageNames.has(p.name.toLowerCase()),
        snippet: 'Not indexed in deps.dev',
      };
    }
    const json = (await res.json()) as DepsDevPackageResponse;
    const versions = (json.versions || []).filter((v) => Boolean(v.versionKey?.version));
    const def =
      versions.find((v) => v.isDefault) ||
      versions
        .filter((v) => !isPrereleaseVersion(v.versionKey!.version!))
        .sort((a, b) => (b.publishedAt || '').localeCompare(a.publishedAt || ''))[0] ||
      versions[versions.length - 1];

    const latest = def?.versionKey?.version || null;
    return {
      packageName: p.name,
      ecosystem: eco,
      currentVersion: p.version,
      latestVersion: latest,
      latestPublishedAt: def?.publishedAt,
      upgradeType: classifyUpgrade(p.version, latest),
      sourceFile: p.sourceFile,
      hasActiveFinding: params.vulnerablePackageNames.has(p.name.toLowerCase()),
      snippet: latest ? buildCompactSnippet(eco, p.name, latest) : '—',
    };
  });

  for (const item of settled) {
    if (item.status === 'fulfilled') {
      rows.push(item.value);
    }
  }

  return rows;
}
