import { BASE_IMAGE_RISK_POLICIES, BUNDLED_OSV_ADVISORIES } from '@/src/data/bundled-advisories';
import { BUNDLED_CISA_KEV_CATALOG } from '@/src/data/cisa-kev-snapshot';
import { calculateCvssBaseScore } from '@/src/lib/cvss';
import { packageKey } from '@/src/lib/osv-client';
import { detectPqcPackage } from '@/src/lib/pqc-audit';
import {
  compareVersions,
  extractFixedVersionFromEvents,
  isVersionAffectedByRange,
} from '@/src/lib/semver';
import { findMatchingRule, mapCweToOwasp } from '@/src/rules';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  CisaKevEntry,
  CorrelatedFinding,
  Ecosystem,
  OsvAdvisory,
  ParsedPackage,
  ServiceNowVitRecord,
  Severity,
} from '@/src/types/vulnlens';

function normalizePackageName(name: string): string {
  return name.trim().toLowerCase();
}

function packagesMatch(a: string, b: string): boolean {
  const na = normalizePackageName(a);
  const nb = normalizePackageName(b);
  if (!na || !nb) return false;
  if (na === nb) return true;
  // Match Maven artifactId against groupId:artifactId if VIT omitted groupId
  const aShort = na.includes(':') ? na.split(':').pop()! : na;
  const bShort = nb.includes(':') ? nb.split(':').pop()! : nb;
  return aShort === bShort && aShort.length >= 4;
}

function extractPrimaryCve(advisory: OsvAdvisory): string {
  const cve = advisory.aliases?.find((a) => a.toUpperCase().startsWith('CVE-'));
  return (cve || advisory.id).toUpperCase();
}

/** The advisory's CVSS v4.0 vector, if it has a valid one (used by AIVSS). */
function findCvssV4Vector(advisory: OsvAdvisory): string | undefined {
  for (const sevItem of advisory.severity || []) {
    const computed = calculateCvssBaseScore(sevItem?.score || '');
    if (computed?.version === '4.0') return computed.vector;
  }
  return undefined;
}

function parseCvssFromAdvisory(advisory: OsvAdvisory): {
  severity: Severity;
  cvssScore: number;
  cvssVector?: string;
  cvssSource: 'CVSS_VECTOR' | 'OSV_SCORE' | 'ESTIMATED';
} {
  // 1. Prefer real mathematical CVSS v3.1 / v3.0 / v4.0 base score from OSV severity vectors
  for (const sevItem of advisory.severity || []) {
    const raw = sevItem?.score || '';
    const computed = calculateCvssBaseScore(raw);
    if (computed) {
      return {
        severity: computed.severity,
        cvssScore: computed.score,
        cvssVector: computed.vector,
        cvssSource: 'CVSS_VECTOR',
      };
    }
    const numericMatch = raw.match(/^(\d+(?:\.\d+)?)$/);
    if (numericMatch) {
      const score = parseFloat(numericMatch[1]);
      if (score >= 0 && score <= 10) {
        const sev: Severity =
          score >= 9.0 ? 'CRITICAL' : score >= 7.0 ? 'HIGH' : score >= 4.0 ? 'MEDIUM' : 'LOW';
        return { severity: sev, cvssScore: Number(score.toFixed(1)), cvssSource: 'OSV_SCORE' };
      }
    }
  }

  // 2. Fallback to database_specific numeric score if provided
  const dbScore = advisory.database_specific?.cvss_score;
  if (typeof dbScore === 'number' && !Number.isNaN(dbScore)) {
    const sev: Severity =
      dbScore >= 9.0 ? 'CRITICAL' : dbScore >= 7.0 ? 'HIGH' : dbScore >= 4.0 ? 'MEDIUM' : 'LOW';
    return { severity: sev, cvssScore: Number(dbScore.toFixed(1)), cvssSource: 'OSV_SCORE' };
  }

  // 3. Fallback to severity label estimation
  const dbSev = advisory.database_specific?.severity?.toUpperCase();
  if (dbSev === 'CRITICAL') return { severity: 'CRITICAL', cvssScore: 9.4, cvssSource: 'ESTIMATED' };
  if (dbSev === 'HIGH') return { severity: 'HIGH', cvssScore: 7.8, cvssSource: 'ESTIMATED' };
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') {
    return { severity: 'MEDIUM', cvssScore: 5.8, cvssSource: 'ESTIMATED' };
  }
  if (dbSev === 'LOW') return { severity: 'LOW', cvssScore: 3.1, cvssSource: 'ESTIMATED' };

  return { severity: 'HIGH', cvssScore: 7.5, cvssSource: 'ESTIMATED' };
}

function extractFixedVersionFromAdvisory(
  advisory: OsvAdvisory,
  pkgName: string,
  currentVersion?: string
): string | undefined {
  let fallbackFixed: string | undefined;
  for (const aff of advisory.affected || []) {
    if (!packagesMatch(aff.package.name, pkgName)) continue;
    for (const r of aff.ranges || []) {
      const fixed = extractFixedVersionFromEvents(r.events);
      if (!fixed) continue;
      if (!fallbackFixed) fallbackFixed = fixed;
      if (currentVersion && isVersionAffectedByRange(currentVersion, r.events)) {
        return fixed;
      }
    }
  }
  return fallbackFixed;
}

function buildManifestDiff(
  pkg: ParsedPackage | undefined,
  fixedVersion: string | undefined,
  ecosystem: Ecosystem,
  packageName: string,
  currentVersion: string
): CorrelatedFinding['manifestDiff'] | undefined {
  if (!fixedVersion) return undefined;

  if (ecosystem === 'Maven') {
    const propMatch = pkg?.resolvedFromProperty?.match(/^\$\{([^}]+)\}$/);
    if (propMatch) {
      const propTag = propMatch[1];
      return {
        filename: pkg?.sourceFile || 'pom.xml',
        language: 'xml',
        before: `<${propTag}>${currentVersion}</${propTag}>`,
        after: `<${propTag}>${fixedVersion}</${propTag}>`,
      };
    }
    const [groupId, artifactId] = packageName.includes(':')
      ? packageName.split(':')
      : ['groupId', packageName];
    if (pkg?.sourceType === 'build.gradle') {
      return {
        filename: pkg.sourceFile,
        language: 'gradle',
        before: `implementation '${groupId}:${artifactId}:${currentVersion}'`,
        after: `implementation '${groupId}:${artifactId}:${fixedVersion}'`,
      };
    }
    return {
      filename: pkg?.sourceFile || 'pom.xml',
      language: 'xml',
      before: `<dependency>\n  <groupId>${groupId}</groupId>\n  <artifactId>${artifactId}</artifactId>\n  <version>${currentVersion}</version>\n</dependency>`,
      after: `<dependency>\n  <groupId>${groupId}</groupId>\n  <artifactId>${artifactId}</artifactId>\n  <version>${fixedVersion}</version>\n</dependency>`,
    };
  }

  if (ecosystem === 'npm') {
    const prefix = pkg?.rawVersion?.startsWith('^')
      ? '^'
      : pkg?.rawVersion?.startsWith('~')
      ? '~'
      : '';
    return {
      filename: pkg?.sourceFile || 'package.json',
      language: 'json',
      before: `"${packageName}": "${pkg?.rawVersion || currentVersion}"`,
      after: `"${packageName}": "${prefix}${fixedVersion}"`,
    };
  }

  if (ecosystem === 'PyPI') {
    if (pkg?.sourceType === 'pyproject.toml') {
      return {
        filename: pkg.sourceFile || 'pyproject.toml',
        language: 'text',
        before: `"${packageName}==${currentVersion}"`,
        after: `"${packageName}>=${fixedVersion}"`,
      };
    }
    return {
      filename: pkg?.sourceFile || 'requirements.txt',
      language: 'text',
      before: `${packageName}==${currentVersion}`,
      after: `${packageName}>=${fixedVersion}`,
    };
  }

  if (ecosystem === 'Go') {
    const curVer = currentVersion.startsWith('v') ? currentVersion : `v${currentVersion}`;
    const fixVer = fixedVersion.startsWith('v') ? fixedVersion : `v${fixedVersion}`;
    return {
      filename: pkg?.sourceFile || 'go.mod',
      language: 'text',
      before: `require ${packageName} ${curVer}`,
      after: `require ${packageName} ${fixVer}`,
    };
  }

  if (ecosystem === 'crates.io') {
    return {
      filename: pkg?.sourceFile || 'Cargo.toml',
      language: 'text',
      before: `${packageName} = "${currentVersion}"`,
      after: `${packageName} = "${fixedVersion}"`,
    };
  }

  if (ecosystem === 'NuGet') {
    return {
      filename: pkg?.sourceFile || 'App.csproj',
      language: 'xml',
      before: `<PackageReference Include="${packageName}" Version="${currentVersion}" />`,
      after: `<PackageReference Include="${packageName}" Version="${fixedVersion}" />`,
    };
  }

  if (ecosystem === 'Packagist') {
    return {
      filename: pkg?.sourceFile || 'composer.json',
      language: 'json',
      before: `"${packageName}": "${currentVersion}"`,
      after: `"${packageName}": "^${fixedVersion}"`,
    };
  }

  if (ecosystem === 'RubyGems') {
    return {
      filename: pkg?.sourceFile || 'Gemfile',
      language: 'text',
      before: `gem "${packageName}", "${currentVersion}"`,
      after: `gem "${packageName}", ">= ${fixedVersion}"`,
    };
  }

  if (ecosystem === 'GitHub Actions') {
    return {
      filename: pkg?.sourceFile || '.github/workflows/ci.yml',
      language: 'text',
      before: `uses: ${packageName}@${currentVersion}`,
      after: `uses: ${packageName}@<40-char-commit-sha> # ${currentVersion}`,
    };
  }

  if (ecosystem === 'Docker') {
    const stageSuffix = pkg?.stageName ? ` AS ${pkg.stageName}` : '';
    return {
      filename: pkg?.sourceFile || 'Dockerfile',
      language: 'dockerfile',
      before: `FROM ${packageName}:${currentVersion}${stageSuffix}`,
      after: `FROM ${fixedVersion}${stageSuffix}`,
    };
  }

  if (ecosystem === 'Cloud / IaC' && pkg?.sourceType === 'terraform-hcl') {
    return {
      filename: pkg.sourceFile || 'versions.tf',
      language: 'text',
      before: `source = "${packageName}"\nversion = "${currentVersion}"`,
      after: `source = "${packageName}"\nversion = ">= ${fixedVersion}"`,
    };
  }

  return undefined;
}

function computeDaysBetween(isoDate: string | undefined, referenceMs: number): number | undefined {
  if (!isoDate) return undefined;
  const parsed = Date.parse(isoDate);
  if (Number.isNaN(parsed)) return undefined;
  return Math.floor((referenceMs - parsed) / (1000 * 60 * 60 * 24));
}

function resolveFindingLifecycleMetrics(params: {
  vitFirstFound?: string;
  vitDueDate?: string;
  osvPublished?: string;
  kevDateAdded?: string;
  kevDueDate?: string;
  eolDate?: string;
  lifecycleState: CorrelatedFinding['lifecycleState'];
  currentVersion?: string;
  fixedVersion?: string;
}): Pick<
  CorrelatedFinding,
  | 'firstFoundAt'
  | 'firstFoundSource'
  | 'publishedAt'
  | 'agingDays'
  | 'slaDueDate'
  | 'slaDaysRemaining'
  | 'fixEffort'
> {
  const nowMs = Date.now();
  let firstFoundAt: string;
  let firstFoundSource: CorrelatedFinding['firstFoundSource'];

  if (params.vitFirstFound) {
    firstFoundAt = params.vitFirstFound.slice(0, 10);
    firstFoundSource = 'ServiceNow VIT';
  } else if (params.osvPublished) {
    firstFoundAt = params.osvPublished.slice(0, 10);
    firstFoundSource = 'OSV Published';
  } else if (params.kevDateAdded) {
    firstFoundAt = params.kevDateAdded.slice(0, 10);
    firstFoundSource = 'CISA KEV';
  } else if (params.eolDate) {
    firstFoundAt = params.eolDate.slice(0, 10);
    firstFoundSource = 'Local Scan';
  } else {
    firstFoundAt = new Date(nowMs).toISOString().slice(0, 10);
    firstFoundSource = 'Local Scan';
  }

  const rawAge = computeDaysBetween(firstFoundAt, nowMs);
  const agingDays = rawAge !== undefined ? Math.max(0, rawAge) : 0;

  // Prefer ServiceNow VIT due date for internal SLA tracking; fall back to CISA KEV due date
  const slaDueDate = params.vitDueDate?.slice(0, 10) || params.kevDueDate?.slice(0, 10);
  let slaDaysRemaining: number | undefined;
  if (slaDueDate) {
    const dueMs = Date.parse(slaDueDate);
    if (!Number.isNaN(dueMs)) {
      slaDaysRemaining = Math.ceil((dueMs - nowMs) / (1000 * 60 * 60 * 24));
    }
  }

  let fixEffort: CorrelatedFinding['fixEffort'] = 'Manual Review';
  if (params.lifecycleState === 'BUILD_DRIFT') {
    fixEffort = 'CI Rebuild';
  } else if (params.lifecycleState === 'BASE_IMAGE_RISK') {
    fixEffort = 'Base Image Upgrade';
  } else if (params.currentVersion && params.fixedVersion) {
    const curMajor = parseInt(params.currentVersion.replace(/^[^0-9]*/, '').split('.')[0] || '0', 10);
    const fixMajor = parseInt(params.fixedVersion.replace(/^[^0-9]*/, '').split('.')[0] || '0', 10);
    fixEffort = !Number.isNaN(curMajor) && !Number.isNaN(fixMajor) && fixMajor > curMajor
      ? 'Major Upgrade'
      : 'Quick Patch';
  }

  return {
    firstFoundAt,
    firstFoundSource,
    publishedAt: params.osvPublished?.slice(0, 10) || params.kevDateAdded?.slice(0, 10),
    agingDays,
    slaDueDate,
    slaDaysRemaining,
    fixEffort,
  };
}

export function correlateWorkspaceFindings(params: {
  packages: ParsedPackage[];
  advisoriesByPackageKey: Map<string, OsvAdvisory[]>;
  vitRecords: ServiceNowVitRecord[];
  artifactRecords: ArtifactScanRecord[];
  kevCatalog?: CisaKevCatalog | null;
}): CorrelatedFinding[] {
  const { packages, advisoriesByPackageKey, vitRecords, artifactRecords } = params;
  const activeKev = params.kevCatalog || BUNDLED_CISA_KEV_CATALOG;

  const kevMap = new Map<string, CisaKevEntry>();
  for (const entry of activeKev.vulnerabilities) {
    kevMap.set(entry.cveID.toUpperCase(), entry);
  }

  const findings: CorrelatedFinding[] = [];
  const consumedVitIds = new Set<string>();
  const consumedArtifactIds = new Set<string>();
  const findingKeySet = new Set<string>();

  // 1. Evaluate all non-Docker manifest packages against OSV advisories + VIT + Artifacts
  const codePackages = packages.filter((p) => p.ecosystem !== 'Docker');

  for (const pkg of codePackages) {
    const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
    const advisories = advisoriesByPackageKey.get(key) || [];

    for (const adv of advisories) {
      const cveId = extractPrimaryCve(adv);
      const allIds = new Set([adv.id, ...(adv.aliases || []), cveId].map((s) => s.toUpperCase()));
      const dedupeKey = `${pkg.ecosystem}::${pkg.name.toLowerCase()}::${cveId}`;
      if (findingKeySet.has(dedupeKey)) continue;
      findingKeySet.add(dedupeKey);

      // Find matching VIT
      const matchedVit = vitRecords.find(
        (v) =>
          (allIds.has(v.cveId.toUpperCase()) || v.cveId.toUpperCase() === cveId) &&
          (!v.packageName || packagesMatch(v.packageName, pkg.name))
      );
      if (matchedVit) consumedVitIds.add(matchedVit.id);

      // Find matching JFrog/Prisma artifact record
      const matchedArt = artifactRecords.find(
        (a) =>
          packagesMatch(a.packageName, pkg.name) &&
          (!a.cveId || allIds.has(a.cveId.toUpperCase()))
      );
      if (matchedArt) consumedArtifactIds.add(matchedArt.id);

      const kevEntry = Array.from(allIds)
        .map((id) => kevMap.get(id))
        .find(Boolean);

      const { severity, cvssScore, cvssVector, cvssSource } = parseCvssFromAdvisory(adv);
      const cvssV4Vector = findCvssV4Vector(adv);
      const fixedVersion =
        extractFixedVersionFromAdvisory(adv, pkg.name, pkg.version) ||
        matchedVit?.fixedVersion ||
        matchedArt?.fixedVersion;

      const cweIds =
        adv.database_specific?.cwe_ids ||
        kevEntry?.cwes ||
        ['CWE-1035'];
      const { owaspCategory, owaspName, owaspAsvs } = mapCweToOwasp(cweIds);
      const rule = findMatchingRule({
        packageName: pkg.name,
        cveId,
        cweIds,
        ecosystem: pkg.ecosystem,
      });

      const lifecycleState = matchedVit ? 'ACTIVE_VIT' : 'PREDICTED_EARLY';
      const firstRange = adv.affected?.[0]?.ranges?.[0]?.events || [];
      const introduced = firstRange.find((e) => e.introduced)?.introduced || '0';
      const affectedRange = fixedVersion ? `>= ${introduced}, < ${fixedVersion}` : `>= ${introduced}`;
      const epssScore = kevEntry ? 0.94 : severity === 'CRITICAL' ? 0.68 : severity === 'HIGH' ? 0.31 : 0.09;
      const epssPercentile = kevEntry ? 99.6 : severity === 'CRITICAL' ? 98.1 : severity === 'HIGH' ? 92.4 : 76.0;

      findings.push({
        id: `fnd-${pkg.ecosystem.toLowerCase()}-${cveId}-${pkg.name.replace(/[^a-z0-9]/gi, '_')}`,
        advisoryId: adv.id,
        cveId,
        aliases: adv.aliases || [],
        title: adv.summary || `${pkg.name} vulnerability (${cveId})`,
        summary: adv.details || adv.summary || 'Known vulnerability detected via OSV advisory matching.',
        ecosystem: pkg.ecosystem,
        packageName: pkg.name,
        scope: pkg.scope,
        manifestVersion: pkg.version,
        artifactVersion: matchedArt?.detectedVersion,
        vitVersion: matchedVit?.detectedVersion,
        fixedVersion,
        affectedRange,
        manifestSource: pkg.sourceFile,
        artifactSource: matchedArt ? `${matchedArt.scanner} (${matchedArt.artifactName})` : undefined,
        ...(pkg.introducedBy && pkg.introducedBy.length > 0 ? { introducedBy: pkg.introducedBy } : {}),
        lifecycleState,
        severity: kevEntry && severity === 'MEDIUM' ? 'HIGH' : severity,
        cvssScore,
        cvssVector,
        cvssSource,
        ...(cvssV4Vector ? { cvssV4Vector } : {}),
        epssScore,
        epssPercentile,
        epssSource: 'ESTIMATED',
        cweIds,
        owaspCategory,
        owaspName,
        owaspAsvs,
        kevEntry,
        vitRecord: matchedVit,
        artifactRecord: matchedArt,
        advisorySource: adv.source || 'BUNDLED_SNAPSHOT',
        references: adv.references || [],
        manifestDiff: buildManifestDiff(pkg, fixedVersion, pkg.ecosystem, pkg.name, pkg.version),
        matchedRuleId: rule?.id,
        ...resolveFindingLifecycleMetrics({
          vitFirstFound: matchedVit?.firstFound,
          vitDueDate: matchedVit?.dueDate,
          osvPublished: adv.published || adv.modified,
          kevDateAdded: kevEntry?.dateAdded,
          kevDueDate: kevEntry?.dueDate,
          lifecycleState,
          currentVersion: pkg.version,
          fixedVersion,
        }),
      });
    }
  }

  // 2. Reconcile remaining ServiceNow VITs & JFrog/Prisma artifact records for BUILD_DRIFT or VIT_ONLY
  for (const vit of vitRecords) {
    if (consumedVitIds.has(vit.id)) continue;

    const matchingPkg = codePackages.find((p) => packagesMatch(p.name, vit.packageName));
    const matchingArt = artifactRecords.find(
      (a) =>
        packagesMatch(a.packageName, vit.packageName) &&
        (!a.cveId || a.cveId.toUpperCase() === vit.cveId.toUpperCase())
    );
    if (matchingArt) consumedArtifactIds.add(matchingArt.id);

    const bundledAdv = BUNDLED_OSV_ADVISORIES.find(
      (a) =>
        a.id.toUpperCase() === vit.cveId.toUpperCase() ||
        a.aliases?.some((al) => al.toUpperCase() === vit.cveId.toUpperCase())
    );

    const ecosystem: Ecosystem =
      matchingPkg?.ecosystem || matchingArt?.ecosystem || vit.ecosystem || 'Maven';
    const fixedVersion =
      vit.fixedVersion ||
      matchingArt?.fixedVersion ||
      (bundledAdv
        ? extractFixedVersionFromAdvisory(bundledAdv, vit.packageName, vit.detectedVersion)
        : undefined);

    const isBuildDrift = Boolean(
      matchingPkg &&
        ((fixedVersion && compareVersions(matchingPkg.version, fixedVersion) >= 0) ||
          (vit.detectedVersion && compareVersions(matchingPkg.version, vit.detectedVersion) > 0))
    );

    const dedupeKey = `${ecosystem}::${(matchingPkg?.name || vit.packageName).toLowerCase()}::${vit.cveId.toUpperCase()}`;
    if (findingKeySet.has(dedupeKey)) continue;
    findingKeySet.add(dedupeKey);

    const kevEntry = kevMap.get(vit.cveId.toUpperCase());
    const cweIds =
      bundledAdv?.database_specific?.cwe_ids || kevEntry?.cwes || ['CWE-1104'];
    const { owaspCategory, owaspName } = mapCweToOwasp(cweIds);
    const rule = findMatchingRule({
      packageName: matchingPkg?.name || vit.packageName,
      cveId: vit.cveId,
      cweIds,
      ecosystem,
    });

    const cvssScore =
      bundledAdv?.database_specific?.cvss_score ??
      (vit.riskRating === 'CRITICAL'
        ? 9.6
        : vit.riskRating === 'HIGH'
        ? 7.8
        : vit.riskRating === 'MEDIUM'
        ? 5.5
        : 3.1);

    findings.push({
      id: `fnd-vit-${vit.vitNumber}-${vit.cveId}`,
      advisoryId: bundledAdv?.id || vit.cveId,
      cveId: vit.cveId,
      aliases: bundledAdv?.aliases || [vit.cveId],
      title: isBuildDrift
        ? `Build Drift: ${matchingPkg?.name || vit.packageName} patched in Git (${matchingPkg?.version}), still vulnerable in deployed artifact (${vit.detectedVersion})`
        : bundledAdv?.summary || `${vit.packageName} flagged in ServiceNow ${vit.vitNumber}`,
      summary: isBuildDrift
        ? `Git manifest (${matchingPkg?.sourceFile}) already specifies patched version ${matchingPkg?.version}, but ServiceNow ${vit.vitNumber}${matchingArt ? ` and ${matchingArt.scanner}` : ''} still observe vulnerable version ${vit.detectedVersion} in production. Trigger a clean CI/CD rebuild and re-deploy to close this VIT.`
        : bundledAdv?.details ||
          `Confirmed in ServiceNow ${vit.vitNumber} on CI ${vit.configurationItem}.`,
      ecosystem,
      packageName: matchingPkg?.name || vit.packageName,
      scope: matchingPkg?.scope || 'runtime',
      manifestVersion: matchingPkg?.version,
      artifactVersion: matchingArt?.detectedVersion,
      vitVersion: vit.detectedVersion,
      fixedVersion,
      manifestSource: matchingPkg?.sourceFile,
      artifactSource: matchingArt
        ? `${matchingArt.scanner} (${matchingArt.artifactName})`
        : undefined,
      lifecycleState: isBuildDrift ? 'BUILD_DRIFT' : 'ACTIVE_VIT',
      severity: vit.riskRating,
      cvssScore: Number(cvssScore.toFixed(1)),
      // A bundled advisory score is a real score; otherwise it is derived from the tracker's rating.
      cvssSource: typeof bundledAdv?.database_specific?.cvss_score === 'number' ? 'OSV_SCORE' : 'ESTIMATED',
      cweIds,
      owaspCategory,
      owaspName,
      kevEntry,
      vitRecord: vit,
      artifactRecord: matchingArt,
      advisorySource: bundledAdv ? 'BUNDLED_SNAPSHOT' : 'VIT_ONLY',
      references: bundledAdv?.references || [],
      manifestDiff: !isBuildDrift
        ? buildManifestDiff(
            matchingPkg,
            fixedVersion,
            ecosystem,
            matchingPkg?.name || vit.packageName,
            matchingPkg?.version || vit.detectedVersion
          )
        : undefined,
      matchedRuleId: rule?.id,
      ...resolveFindingLifecycleMetrics({
        vitFirstFound: vit.firstFound,
        vitDueDate: vit.dueDate,
        osvPublished: bundledAdv?.published || bundledAdv?.modified,
        kevDateAdded: kevEntry?.dateAdded,
        kevDueDate: kevEntry?.dueDate,
        lifecycleState: isBuildDrift ? 'BUILD_DRIFT' : 'ACTIVE_VIT',
        currentVersion: matchingPkg?.version || vit.detectedVersion,
        fixedVersion,
      }),
    });
  }

  // 3. Reconcile remaining JFrog Xray / Prisma Cloud artifact records (detect Git-patched vs Artifact-stale BUILD_DRIFT!)
  for (const art of artifactRecords) {
    if (consumedArtifactIds.has(art.id)) continue;

    const matchingPkg = codePackages.find((p) => packagesMatch(p.name, art.packageName));
    const cveId = (art.cveId || `ART-${art.packageName}`).toUpperCase();
    const dedupeKey = `${art.ecosystem}::${(matchingPkg?.name || art.packageName).toLowerCase()}::${cveId}`;
    if (findingKeySet.has(dedupeKey)) continue;
    findingKeySet.add(dedupeKey);

    const bundledAdv = BUNDLED_OSV_ADVISORIES.find(
      (a) =>
        a.id.toUpperCase() === cveId ||
        a.aliases?.some((al) => al.toUpperCase() === cveId)
    );
    const fixedVersion =
      art.fixedVersion ||
      (bundledAdv
        ? extractFixedVersionFromAdvisory(bundledAdv, art.packageName, art.detectedVersion)
        : undefined);

    const isBuildDrift = Boolean(
      matchingPkg &&
        ((fixedVersion && compareVersions(matchingPkg.version, fixedVersion) >= 0) ||
          (art.detectedVersion && compareVersions(matchingPkg.version, art.detectedVersion) > 0))
    );

    const kevEntry = kevMap.get(cveId);
    const cweIds = bundledAdv?.database_specific?.cwe_ids || kevEntry?.cwes || ['CWE-1104'];
    const { owaspCategory, owaspName } = mapCweToOwasp(cweIds);
    const sev = art.severity || 'HIGH';
    const cvssScore =
      bundledAdv?.database_specific?.cvss_score ??
      (sev === 'CRITICAL' ? 9.2 : sev === 'HIGH' ? 7.5 : sev === 'MEDIUM' ? 5.6 : 3.2);
    const rule = findMatchingRule({
      packageName: matchingPkg?.name || art.packageName,
      cveId,
      cweIds,
      ecosystem: art.ecosystem,
    });

    findings.push({
      id: `fnd-art-${art.id}-${cveId}`,
      advisoryId: bundledAdv?.id || cveId,
      cveId,
      aliases: bundledAdv?.aliases || [cveId],
      title: isBuildDrift
        ? `Build Drift: ${matchingPkg?.name || art.packageName} patched in Git (${matchingPkg?.version}), stale in ${art.scanner} (${art.detectedVersion})`
        : bundledAdv?.summary || `${art.packageName} flagged in ${art.scanner}`,
      summary: isBuildDrift
        ? `${matchingPkg?.sourceFile} has already upgraded ${matchingPkg?.name} to ${matchingPkg?.version}, yet ${art.scanner} artifact (${art.artifactName}) still contains vulnerable version ${art.detectedVersion}. Rebuild and republish the artifact.`
        : bundledAdv?.details || `Detected in ${art.scanner} artifact ${art.artifactName}.`,
      ecosystem: art.ecosystem,
      packageName: matchingPkg?.name || art.packageName,
      scope: matchingPkg?.scope || 'runtime',
      manifestVersion: matchingPkg?.version,
      artifactVersion: art.detectedVersion,
      fixedVersion,
      manifestSource: matchingPkg?.sourceFile,
      artifactSource: `${art.scanner} (${art.artifactName})`,
      lifecycleState: isBuildDrift ? 'BUILD_DRIFT' : 'PREDICTED_EARLY',
      severity: sev,
      cvssScore: Number(cvssScore.toFixed(1)),
      cvssSource: typeof bundledAdv?.database_specific?.cvss_score === 'number' ? 'OSV_SCORE' : 'ESTIMATED',
      cweIds,
      owaspCategory,
      owaspName,
      kevEntry,
      artifactRecord: art,
      advisorySource: bundledAdv ? 'BUNDLED_SNAPSHOT' : 'VIT_ONLY',
      references: bundledAdv?.references || [],
      manifestDiff: !isBuildDrift
        ? buildManifestDiff(
            matchingPkg,
            fixedVersion,
            art.ecosystem,
            matchingPkg?.name || art.packageName,
            matchingPkg?.version || art.detectedVersion
          )
        : undefined,
      matchedRuleId: rule?.id,
      ...resolveFindingLifecycleMetrics({
        osvPublished: bundledAdv?.published || bundledAdv?.modified,
        kevDateAdded: kevEntry?.dateAdded,
        kevDueDate: kevEntry?.dueDate,
        lifecycleState: isBuildDrift ? 'BUILD_DRIFT' : 'PREDICTED_EARLY',
        currentVersion: matchingPkg?.version || art.detectedVersion,
        fixedVersion,
      }),
    });
  }

  // 4. Dockerfile FROM Base Image Risk Analysis
  const dockerPackages = packages.filter((p) => p.ecosystem === 'Docker');
  for (const dkr of dockerPackages) {
    const baseName = dkr.name.split('/').pop()?.toLowerCase() || dkr.name.toLowerCase();
    const policy = BASE_IMAGE_RISK_POLICIES.find(
      (pol) => baseName === pol.imagePrefix && pol.tagPattern.test(dkr.version)
    );

    const isLatestTag = dkr.version.toLowerCase() === 'latest';
    if (!policy && !isLatestTag) continue;

    const cveId = policy?.cveId || 'BASE-UNPINNED-LATEST';
    const kevEntry = policy ? kevMap.get(policy.cveId.toUpperCase()) : undefined;
    const cweIds = policy?.cweIds || ['CWE-1104', 'CWE-16'];
    const { owaspCategory, owaspName } = mapCweToOwasp(cweIds);
    const recommendedTag = policy?.recommendedTag || `${dkr.name}:<pin-lts-version-and-digest>`;
    const rule = findMatchingRule({
      packageName: baseName,
      cveId,
      cweIds,
      ecosystem: 'Docker',
    });

    findings.push({
      id: `fnd-docker-${dkr.id}`,
      advisoryId: cveId,
      cveId,
      aliases: policy ? [policy.cveId] : [],
      title: policy?.title || `Unpinned Docker base image tag (${dkr.name}:latest)`,
      summary:
        policy?.rationale ||
        'Using mutable :latest tags prevents reproducible security audits and can silently pull breaking or vulnerable OS layers.',
      ecosystem: 'Docker',
      packageName: dkr.name,
      scope: 'runtime',
      manifestVersion: dkr.version,
      fixedVersion: recommendedTag,
      manifestSource: `${dkr.sourceFile}${dkr.stageName ? ` (stage: ${dkr.stageName})` : ''}`,
      lifecycleState: 'BASE_IMAGE_RISK',
      severity: policy?.severity || 'MEDIUM',
      cvssScore: policy?.cvssScore || 5.5,
      cvssSource: 'ESTIMATED',
      cweIds,
      owaspCategory,
      owaspName,
      kevEntry,
      advisorySource: 'BASE_IMAGE_ENGINE',
      references: [
        { type: 'ADVISORY', url: 'https://endoflife.date/' },
        ...(policy?.cveId
          ? [{ type: 'ADVISORY', url: `https://nvd.nist.gov/vuln/detail/${policy.cveId}` }]
          : []),
      ],
      manifestDiff: buildManifestDiff(dkr, recommendedTag, 'Docker', dkr.name, dkr.version),
      matchedRuleId: rule?.id,
      ...resolveFindingLifecycleMetrics({
        eolDate: policy?.eolDate,
        kevDateAdded: kevEntry?.dateAdded,
        kevDueDate: kevEntry?.dueDate,
        lifecycleState: 'BASE_IMAGE_RISK',
        currentVersion: dkr.version,
        fixedVersion: recommendedTag,
      }),
      baseImageDetail: {
        currentTag: `${dkr.name}:${dkr.version}`,
        recommendedTag,
        eolDate: policy?.eolDate,
        rationale:
          policy?.rationale || 'Pin to an actively supported minimal LTS or distroless image tag.',
      },
    });
  }

  // 5. Evaluate NSA / CISA / NIST Dec 31, 2026 PQC Transition & Deprecated Cryptographic Systems
  for (const pkg of codePackages) {
    const pqc = detectPqcPackage(pkg);
    if (!pqc) continue;
    const dedupeKey = `${pkg.ecosystem}::${pkg.name.toLowerCase()}::${pqc.advisoryId}`;
    if (findingKeySet.has(dedupeKey)) continue;
    findingKeySet.add(dedupeKey);

    const cweIds = ['CWE-327'];
    const { owaspCategory, owaspName, owaspAsvs } = mapCweToOwasp(cweIds);
    findings.push({
      id: `fnd-pqc-${pkg.ecosystem.toLowerCase()}-${pqc.advisoryId}-${pkg.name.replace(/[^a-z0-9]/gi, '_')}`,
      advisoryId: pqc.advisoryId,
      cveId: pqc.advisoryId,
      aliases: [],
      title:
        pqc.tier === 'IMMEDIATE'
          ? `Immediate Crypto Mitigation Required: ${pkg.name} (${pqc.algorithmFamily})`
          : `NIST 2027 Curve Cutoff: ${pkg.name} (${pqc.algorithmFamily})`,
      summary: pqc.plainSummary,
      ecosystem: pkg.ecosystem,
      packageName: pkg.name,
      scope: pkg.scope,
      manifestVersion: pkg.version,
      fixedVersion: pqc.recommendedReplacement,
      manifestSource: pkg.sourceFile,
      ...(pkg.introducedBy && pkg.introducedBy.length > 0 ? { introducedBy: pkg.introducedBy } : {}),
      lifecycleState: 'PREDICTED_EARLY',
      severity: pqc.severity,
      cvssScore: pqc.cvssScore,
      cvssSource: 'ESTIMATED',
      cweIds,
      owaspCategory,
      owaspName,
      owaspAsvs,
      advisorySource: 'BUNDLED_SNAPSHOT',
      references: [
        { type: 'ADVISORY', url: 'https://csrc.nist.gov/projects/post-quantum-cryptography' },
      ],
      matchedRuleId: pqc.matchedRuleId,
      ...resolveFindingLifecycleMetrics({
        lifecycleState: 'PREDICTED_EARLY',
        currentVersion: pkg.version,
        fixedVersion: pqc.recommendedReplacement,
      }),
    });
  }

  // Sort by Priority: KEV first, then Severity, then CVSS descending
  const sevWeight: Record<Severity, number> = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
  };

  findings.sort((a, b) => {
    const kevDiff = Number(Boolean(b.kevEntry)) - Number(Boolean(a.kevEntry));
    if (kevDiff !== 0) return kevDiff;
    const sevDiff = sevWeight[b.severity] - sevWeight[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.cvssScore - a.cvssScore;
  });

  return findings;
}
