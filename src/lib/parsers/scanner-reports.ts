/** Third-party scanner reports: Trivy, Grype, SARIF, OWASP Dependency-Check, JFrog/Prisma, npm audit/Snyk. */
import { parsePurl } from '@/src/lib/parsers/purl';
import {
  cleanSemver,
  MAX_PARSED_PACKAGES,
  normalizeSeverity,
  safeJsonObject,
  uid,
} from '@/src/lib/parsers/shared';
import { extractXmlTagText, findXmlOpenTag } from '@/src/lib/parsers/xml';
import { assertSafeXmlInput } from '@/src/lib/sanitize';
import type { ArtifactScanRecord, Ecosystem, ParsedPackage, Severity } from '@/src/types/vulnlens';

// 8. JFrog Xray & Prisma Cloud JSON parser
export function parseArtifactScanJson(
  content: string,
  filename = 'artifact-scan.json'
): ArtifactScanRecord[] {
  const parsed = safeJsonObject<Record<string, any>>(content, 'artifact scan JSON');
  const records: ArtifactScanRecord[] = [];

  // JFrog Xray structure
  if (Array.isArray(parsed.vulnerabilities)) {
    const artifactName = String(parsed.artifact || parsed.summary?.artifact || filename);
    for (const vuln of parsed.vulnerabilities) {
      const cveId = String(vuln.cves?.[0]?.cve || vuln.cve || vuln.issue_id || '').toUpperCase();
      const severity = normalizeSeverity(vuln.severity);
      const components = vuln.components as Record<string, { fixed_versions?: string[] }> | undefined;
      if (!components) continue;

      for (const [compKey, compMeta] of Object.entries(components)) {
        // Format examples: gav://org.yaml:snakeyaml:1.33, npm://lodash:4.17.15, pypi://urllib3:2.0.7
        const protoMatch = compKey.match(/^([a-z0-9+.-]+):\/\/(.+)$/i);
        const scheme = protoMatch?.[1]?.toLowerCase() || '';
        const body = protoMatch?.[2] || compKey;

        let ecosystem: Ecosystem = 'Maven';
        let packageName = body;
        let version = '';

        if (scheme === 'gav' || scheme === 'maven') {
          ecosystem = 'Maven';
          const parts = body.split(':');
          if (parts.length >= 3) {
            packageName = `${parts[0]}:${parts[1]}`;
            version = parts[2];
          }
        } else if (scheme === 'npm') {
          ecosystem = 'npm';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon);
            version = body.slice(lastColon + 1);
          }
        } else if (scheme === 'pypi') {
          ecosystem = 'PyPI';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon).toLowerCase();
            version = body.slice(lastColon + 1);
          }
        } else if (scheme === 'docker') {
          ecosystem = 'Docker';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon);
            version = body.slice(lastColon + 1);
          }
        }

        records.push({
          id: uid('art'),
          scanner: 'JFrog Xray',
          artifactName,
          packageName,
          ecosystem,
          detectedVersion: cleanSemver(version),
          cveId: cveId || undefined,
          fixedVersion: compMeta?.fixed_versions?.[0]
            ? cleanSemver(compMeta.fixed_versions[0])
            : undefined,
          severity,
          sourceFile: filename,
        });
      }
    }
    return records;
  }

  // Prisma Cloud Twistcli JSON structure
  if (Array.isArray(parsed.results)) {
    for (const result of parsed.results) {
      const artifactName = String(result.name || result.id || filename);
      const vulns = Array.isArray(result.vulnerabilities) ? result.vulnerabilities : [];
      for (const v of vulns) {
        const pkgType = String(v.packageType || v.type || '').toLowerCase();
        const ecosystem: Ecosystem =
          pkgType.includes('jar') || pkgType.includes('java') || pkgType.includes('maven')
            ? 'Maven'
            : pkgType.includes('node') || pkgType.includes('npm')
            ? 'npm'
            : pkgType.includes('python') || pkgType.includes('pypi')
            ? 'PyPI'
            : 'Docker';

        records.push({
          id: uid('prisma'),
          scanner: 'Prisma Cloud',
          artifactName,
          packageName: String(v.packageName || v.package || 'unknown'),
          ecosystem,
          detectedVersion: cleanSemver(String(v.packageVersion || v.version || '')),
          cveId: v.id ? String(v.id).toUpperCase() : undefined,
          fixedVersion: v.fixedVersion ? cleanSemver(String(v.fixedVersion)) : undefined,
          severity: normalizeSeverity(v.severity),
          baseImage: result.baseImage,
          sourceFile: filename,
        });
      }
    }
  }

  return records;
}

function mapTrivyTypeToEcosystem(rawType?: string): Ecosystem {
  const t = (rawType || '').toLowerCase();
  if (t.includes('pom') || t.includes('jar') || t.includes('java') || t.includes('gradle')) return 'Maven';
  if (t.includes('npm') || t.includes('yarn') || t.includes('pnpm') || t.includes('node')) return 'npm';
  if (t.includes('pip') || t.includes('python') || t.includes('poetry')) return 'PyPI';
  if (t.includes('go')) return 'Go';
  if (t.includes('cargo') || t.includes('rust')) return 'crates.io';
  if (t.includes('nuget') || t.includes('dotnet')) return 'NuGet';
  if (t.includes('alpine')) return 'Alpine';
  if (t.includes('debian') || t.includes('ubuntu')) return 'Debian';
  return 'npm';
}

// 17. Trivy JSON vulnerability & package report parser (works 100% offline!)
export function parseTrivyJson(
  content: string,
  filename = 'trivy-report.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<{
    ArtifactName?: string;
    Results?: Array<{
      Target?: string;
      Type?: string;
      Packages?: Array<{ Name?: string; Version?: string; Identifier?: { PURL?: string } }>;
      Vulnerabilities?: Array<{
        VulnerabilityID?: string;
        PkgName?: string;
        InstalledVersion?: string;
        FixedVersion?: string;
        Severity?: string;
        PkgIdentifier?: { PURL?: string };
      }>;
    }>;
  }>(content, 'Trivy JSON report');

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPkgs = new Set<string>();
  const artifactName = parsed.ArtifactName || filename;

  for (const res of parsed.Results || []) {
    const fallbackEco = mapTrivyTypeToEcosystem(res.Type);

    for (const p of res.Packages || []) {
      if (packages.length >= MAX_PARSED_PACKAGES) break;
      const purlInfo = p.Identifier?.PURL ? parsePurl(p.Identifier.PURL) : null;
      const eco = purlInfo?.ecosystem || fallbackEco;
      const name = purlInfo?.name || p.Name || '';
      const version = purlInfo?.version || cleanSemver(p.Version || '');
      if (!name || !version) continue;
      const key = `${eco}::${name}@${version}`;
      if (seenPkgs.has(key)) continue;
      seenPkgs.add(key);
      packages.push({
        id: uid('trv'),
        ecosystem: eco,
        name,
        version,
        rawVersion: p.Version || version,
        scope: 'runtime',
        sourceFile: res.Target || filename,
        sourceType: 'trivy-json',
      });
    }

    for (const v of res.Vulnerabilities || []) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      const purlInfo = v.PkgIdentifier?.PURL ? parsePurl(v.PkgIdentifier.PURL) : null;
      const eco = purlInfo?.ecosystem || fallbackEco;
      const name = purlInfo?.name || v.PkgName || '';
      const installed = purlInfo?.version || cleanSemver(v.InstalledVersion || '');
      if (!name) continue;

      if (installed) {
        const key = `${eco}::${name}@${installed}`;
        if (!seenPkgs.has(key) && packages.length < MAX_PARSED_PACKAGES) {
          seenPkgs.add(key);
          packages.push({
            id: uid('trv'),
            ecosystem: eco,
            name,
            version: installed,
            rawVersion: v.InstalledVersion || installed,
            scope: 'runtime',
            sourceFile: res.Target || filename,
            sourceType: 'trivy-json',
          });
        }
      }

      const firstFixed = v.FixedVersion
        ? cleanSemver(v.FixedVersion.split(',')[0].trim())
        : undefined;

      artifacts.push({
        id: uid('trvart'),
        scanner: 'Trivy',
        artifactName: res.Target || artifactName,
        packageName: name,
        ecosystem: eco,
        detectedVersion: installed,
        cveId: v.VulnerabilityID ? v.VulnerabilityID.toUpperCase() : undefined,
        fixedVersion: firstFixed || undefined,
        severity: normalizeSeverity(v.Severity),
        sourceFile: filename,
      });
    }
  }

  return { packages, artifacts };
}

// 18. Anchore Grype JSON vulnerability report parser (works 100% offline!)
export function parseGrypeJson(
  content: string,
  filename = 'grype-report.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<{
    source?: { target?: { userInput?: string } | string };
    matches?: Array<{
      vulnerability?: {
        id?: string;
        severity?: string;
        fix?: { versions?: string[] };
      };
      artifact?: {
        name?: string;
        version?: string;
        type?: string;
        purl?: string;
      };
    }>;
  }>(content, 'Grype JSON report');

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPkgs = new Set<string>();
  const artifactName =
    typeof parsed.source?.target === 'string'
      ? parsed.source.target
      : parsed.source?.target?.userInput || filename;

  for (const m of parsed.matches || []) {
    if (artifacts.length >= MAX_PARSED_PACKAGES) break;
    const art = m.artifact;
    const vuln = m.vulnerability;
    if (!art?.name) continue;
    const purlInfo = art.purl ? parsePurl(art.purl) : null;
    const eco = purlInfo?.ecosystem || mapTrivyTypeToEcosystem(art.type);
    const name = purlInfo?.name || art.name;
    const version = purlInfo?.version || cleanSemver(art.version || '');

    if (version) {
      const key = `${eco}::${name}@${version}`;
      if (!seenPkgs.has(key) && packages.length < MAX_PARSED_PACKAGES) {
        seenPkgs.add(key);
        packages.push({
          id: uid('gry'),
          ecosystem: eco,
          name,
          version,
          rawVersion: art.version || version,
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'grype-json',
        });
      }
    }

    artifacts.push({
      id: uid('gryart'),
      scanner: 'Grype',
      artifactName,
      packageName: name,
      ecosystem: eco,
      detectedVersion: version,
      cveId: vuln?.id ? vuln.id.toUpperCase() : undefined,
      fixedVersion: vuln?.fix?.versions?.[0] ? cleanSemver(vuln.fix.versions[0]) : undefined,
      severity: normalizeSeverity(vuln?.severity),
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}

// 19. SARIF 2.1.0 report parser (CodeQL, Trivy SARIF, Grype SARIF, Snyk, Semgrep — works 100% offline!)
export function parseSarifJson(
  content: string,
  filename = 'results.sarif'
): ArtifactScanRecord[] {
  const parsed = safeJsonObject<{
    runs?: Array<{
      tool?: {
        driver?: {
          name?: string;
          rules?: Array<{
            id?: string;
            shortDescription?: { text?: string };
            properties?: { 'security-severity'?: string; tags?: string[] };
          }>;
        };
      };
      results?: Array<{
        ruleId?: string;
        level?: string;
        message?: { text?: string };
        locations?: Array<{
          physicalLocation?: { artifactLocation?: { uri?: string } };
        }>;
        properties?: {
          packageName?: string;
          packageVersion?: string;
          fixedVersion?: string;
          ecosystem?: string;
        };
      }>;
    }>;
  }>(content, 'SARIF 2.1.0 report');

  const artifacts: ArtifactScanRecord[] = [];

  for (const run of parsed.runs || []) {
    const toolName = run.tool?.driver?.name || 'SARIF';
    const ruleMap = new Map<string, { score?: number }>();
    for (const r of run.tool?.driver?.rules || []) {
      if (!r.id) continue;
      const rawScore = Number.parseFloat(r.properties?.['security-severity'] || '');
      ruleMap.set(r.id, { score: Number.isFinite(rawScore) ? rawScore : undefined });
    }

    for (const res of run.results || []) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      const ruleId = res.ruleId || 'SARIF-FINDING';
      const msg = (res.message?.text || '').slice(0, 500);
      const uri = res.locations?.[0]?.physicalLocation?.artifactLocation?.uri || filename;
      const cveMatch = `${ruleId} ${msg}`.match(/\b(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/i);
      const cveId = cveMatch ? cveMatch[1].toUpperCase() : ruleId;

      const ruleScore = ruleMap.get(ruleId)?.score;
      let severity: Severity = 'MEDIUM';
      if (ruleScore !== undefined) {
        severity = ruleScore >= 9 ? 'CRITICAL' : ruleScore >= 7 ? 'HIGH' : ruleScore >= 4 ? 'MEDIUM' : 'LOW';
      } else if (res.level === 'error') {
        severity = 'HIGH';
      } else if (res.level === 'note') {
        severity = 'LOW';
      }

      const pkgName = res.properties?.packageName || uri;
      const eco: Ecosystem = res.properties?.ecosystem
        ? mapTrivyTypeToEcosystem(res.properties.ecosystem)
        : uri.endsWith('pom.xml') || uri.includes('.java')
        ? 'Maven'
        : uri.endsWith('go.mod') || uri.includes('.go')
        ? 'Go'
        : uri.includes('.py') || uri.includes('requirements')
        ? 'PyPI'
        : uri.includes('Dockerfile')
        ? 'Docker'
        : 'npm';

      artifacts.push({
        id: uid('sarif'),
        scanner: 'SARIF',
        artifactName: `${toolName}: ${uri}`,
        packageName: pkgName,
        ecosystem: eco,
        detectedVersion: cleanSemver(res.properties?.packageVersion || ''),
        cveId,
        fixedVersion: res.properties?.fixedVersion ? cleanSemver(res.properties.fixedVersion) : undefined,
        severity,
        sourceFile: filename,
      });
    }
  }

  return artifacts;
}

// 22. OWASP Dependency-Check XML report parser (works 100% offline!)
export function parseOwaspDependencyCheckXml(
  content: string,
  filename = 'dependency-check-report.xml'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  assertSafeXmlInput(content);
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seen = new Set<string>();

  let pos = 0;
  while (pos < content.length && packages.length < MAX_PARSED_PACKAGES) {
    const start = findXmlOpenTag(content, 'dependency', pos);
    if (start === -1) break;
    const end = content.indexOf('</dependency>', start);
    if (end === -1) break;
    const block = content.slice(start, end + '</dependency>'.length);
    pos = end + '</dependency>'.length;

    const fileName = extractXmlTagText(block, 'fileName');
    const pkgStart = findXmlOpenTag(block, 'package', 0);
    const pkgEnd = pkgStart !== -1 ? block.indexOf('</package>', pkgStart) : -1;
    const pkgBlock = pkgStart !== -1 && pkgEnd !== -1 ? block.slice(pkgStart, pkgEnd + '</package>'.length) : '';
    const idTag = (pkgBlock ? extractXmlTagText(pkgBlock, 'id') : '') || extractXmlTagText(block, 'id');
    const purlInfo = idTag.startsWith('pkg:') ? parsePurl(idTag) : null;
    const ecosystem: Ecosystem = purlInfo?.ecosystem || (fileName.endsWith('.jar') ? 'Maven' : 'npm');
    const pkgName = purlInfo?.name || fileName.replace(/\.(jar|tgz|whl|nupkg)$/i, '');
    const version = purlInfo?.version || '';

    if (pkgName && version) {
      const key = `${ecosystem}::${pkgName}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        packages.push({
          id: uid('odc'),
          ecosystem,
          name: pkgName,
          version,
          rawVersion: version,
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'owasp-dc-xml',
        });
      }
    }

    let vpos = 0;
    while (vpos < block.length && artifacts.length < MAX_PARSED_PACKAGES) {
      const vs = findXmlOpenTag(block, 'vulnerability', vpos);
      if (vs === -1) break;
      const ve = block.indexOf('</vulnerability>', vs);
      if (ve === -1) break;
      const vblock = block.slice(vs, ve + '</vulnerability>'.length);
      vpos = ve + '</vulnerability>'.length;

      const cveId = extractXmlTagText(vblock, 'name').toUpperCase();
      const severity = normalizeSeverity(extractXmlTagText(vblock, 'severity'));
      if (!cveId) continue;

      artifacts.push({
        id: uid('odcv'),
        scanner: 'OWASP Dependency-Check',
        artifactName: fileName || filename,
        packageName: pkgName || 'unknown',
        ecosystem,
        detectedVersion: version,
        cveId,
        severity,
        sourceFile: filename,
      });
    }
  }

  return { packages, artifacts };
}

// 24. Universal Scanner JSON parser (npm audit --json, Snyk CLI JSON, Dependabot & generic findings JSON)
export function parseUniversalScannerJson(
  content: string,
  filename = 'scanner-report.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<Record<string, any>>(content, 'scanner JSON report');
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPkgs = new Set<string>();

  const recordPkg = (eco: Ecosystem, name: string, version: string) => {
    if (!name || !version || packages.length >= MAX_PARSED_PACKAGES) return;
    const key = `${eco}::${name}@${version}`;
    if (seenPkgs.has(key)) return;
    seenPkgs.add(key);
    packages.push({
      id: uid('scnpkg'),
      ecosystem: eco,
      name,
      version,
      rawVersion: version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'scanner-json',
    });
  };

  // A. npm audit --json v2 (`vulnerabilities` object keyed by package name)
  if (
    parsed.vulnerabilities &&
    !Array.isArray(parsed.vulnerabilities) &&
    typeof parsed.vulnerabilities === 'object'
  ) {
    for (const [pkgName, entry] of Object.entries(parsed.vulnerabilities as Record<string, any>)) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      if (!entry || typeof entry !== 'object') continue;
      const viaList = Array.isArray(entry.via) ? entry.via : [];
      const detailedVia = viaList.filter((v: unknown) => v && typeof v === 'object') as Array<
        Record<string, any>
      >;
      const detectedVer = cleanSemver(String(entry.range || ''));
      const fixedVer =
        typeof entry.fixAvailable === 'object' && entry.fixAvailable?.version
          ? cleanSemver(String(entry.fixAvailable.version))
          : undefined;

      if (detailedVia.length > 0) {
        for (const v of detailedVia) {
          if (artifacts.length >= MAX_PARSED_PACKAGES) break;
          const urlStr = String(v.url || '');
          const ghsaMatch = urlStr.match(/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/i);
          const cveId = ghsaMatch
            ? ghsaMatch[0].toUpperCase()
            : v.source
            ? `NPM-${v.source}`
            : undefined;
          artifacts.push({
            id: uid('npmaud'),
            scanner: 'npm audit',
            artifactName: filename,
            packageName: pkgName,
            ecosystem: 'npm',
            detectedVersion: detectedVer,
            cveId,
            fixedVersion: fixedVer,
            severity: normalizeSeverity(v.severity || entry.severity),
            sourceFile: filename,
          });
        }
      } else {
        artifacts.push({
          id: uid('npmaud'),
          scanner: 'npm audit',
          artifactName: filename,
          packageName: pkgName,
          ecosystem: 'npm',
          detectedVersion: detectedVer,
          fixedVersion: fixedVer,
          severity: normalizeSeverity(entry.severity),
          sourceFile: filename,
        });
      }
    }
    return { packages, artifacts };
  }

  // B. Snyk CLI JSON (`vulnerabilities` array with packageName / identifiers)
  if (Array.isArray(parsed.vulnerabilities)) {
    const fallbackEco = mapTrivyTypeToEcosystem(parsed.packageManager);
    for (const v of parsed.vulnerabilities as Array<Record<string, any>>) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      const pkgName = String(v.packageName || v.moduleName || v.name || '');
      if (!pkgName) continue;
      const ver = cleanSemver(String(v.version || ''));
      const cveId = String(
        v.identifiers?.CVE?.[0] || v.identifiers?.GHSA?.[0] || v.cve || v.id || ''
      ).toUpperCase();
      const fixedVer = Array.isArray(v.fixedIn) && v.fixedIn[0]
        ? cleanSemver(String(v.fixedIn[0]))
        : v.fixedVersion
        ? cleanSemver(String(v.fixedVersion))
        : undefined;
      recordPkg(fallbackEco, pkgName, ver);
      artifacts.push({
        id: uid('snyk'),
        scanner: v.identifiers || String(v.id || '').startsWith('SNYK-') ? 'Snyk' : 'Scanner JSON',
        artifactName: String(parsed.projectName || parsed.displayTargetFile || filename),
        packageName: pkgName,
        ecosystem: fallbackEco,
        detectedVersion: ver,
        cveId: cveId || undefined,
        fixedVersion: fixedVer,
        severity: normalizeSeverity(v.severity),
        sourceFile: filename,
      });
    }
    return { packages, artifacts };
  }

  // C. Generic scanner JSON (`findings`, `issues`, `alerts`, or `advisories` object)
  const genericList: Array<Record<string, any>> = Array.isArray(parsed.findings)
    ? parsed.findings
    : Array.isArray(parsed.issues)
    ? parsed.issues
    : Array.isArray(parsed.alerts)
    ? parsed.alerts
    : parsed.advisories && typeof parsed.advisories === 'object'
    ? (Object.values(parsed.advisories) as Array<Record<string, any>>)
    : [];

  for (const item of genericList) {
    if (artifacts.length >= MAX_PARSED_PACKAGES) break;
    if (!item || typeof item !== 'object') continue;
    const purlInfo = typeof item.purl === 'string' ? parsePurl(item.purl) : null;
    const eco =
      purlInfo?.ecosystem ||
      (item.ecosystem ? mapTrivyTypeToEcosystem(String(item.ecosystem)) : 'npm');
    const pkgName =
      purlInfo?.name ||
      String(
        item.packageName ||
          item.package ||
          item.module_name ||
          item.component ||
          item.dependency?.package?.name ||
          item.file ||
          ''
      );
    if (!pkgName) continue;
    const ver =
      purlInfo?.version ||
      cleanSemver(String(item.installedVersion || item.version || item.detectedVersion || ''));
    const cveId = String(
      item.cveId ||
        item.cve ||
        item.cves?.[0] ||
        item.vulnerabilityId ||
        item.security_advisory?.cve_id ||
        item.id ||
        ''
    ).toUpperCase();
    const fixedVer =
      item.fixedVersion || item.patched_versions
        ? cleanSemver(String(item.fixedVersion || item.patched_versions))
        : undefined;

    recordPkg(eco, pkgName, ver);
    artifacts.push({
      id: uid('scn'),
      scanner: parsed.advisories ? 'npm audit' : 'Scanner JSON',
      artifactName: String(item.artifact || item.target || filename),
      packageName: pkgName,
      ecosystem: eco,
      detectedVersion: ver,
      cveId: cveId || undefined,
      fixedVersion: fixedVer,
      severity: normalizeSeverity(
        item.severity || item.security_advisory?.severity || item.risk || 'MEDIUM'
      ),
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}
