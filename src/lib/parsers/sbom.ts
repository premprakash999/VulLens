/** Software bills of materials: CycloneDX (JSON/XML) and SPDX JSON. */
import { parsePurl } from '@/src/lib/parsers/purl';
import {
  cleanSemver,
  inferEcosystem,
  MAX_PARSED_PACKAGES,
  normalizeSeverity,
  safeJsonObject,
  uid,
} from '@/src/lib/parsers/shared';
import { extractXmlAttr, extractXmlTagText, findXmlOpenTag } from '@/src/lib/parsers/xml';
import { assertSafeXmlInput } from '@/src/lib/sanitize';
import type { ArtifactScanRecord, Ecosystem, ParsedPackage } from '@/src/types/vulnlens';

// 15. CycloneDX 1.4/1.5/1.6 SBOM + VEX JSON parser (works 100% offline!)
export function parseCycloneDxSbom(
  content: string,
  filename = 'bom.cdx.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<{
    metadata?: { component?: { name?: string } };
    components?: Array<{
      name?: string;
      group?: string;
      version?: string;
      purl?: string;
      scope?: string;
      type?: string;
      'bom-ref'?: string;
    }>;
    vulnerabilities?: Array<{
      id?: string;
      ratings?: Array<{ severity?: string; score?: number }>;
      affects?: Array<{ ref?: string; versions?: Array<{ version?: string; status?: string }> }>;
      recommendation?: string;
    }>;
  }>(content, 'CycloneDX SBOM');

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const refToPkg = new Map<string, ParsedPackage>();
  const seen = new Set<string>();
  const artifactName = parsed.metadata?.component?.name || filename;

  for (const comp of parsed.components || []) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const purlInfo = comp.purl ? parsePurl(comp.purl) : null;
    const ecosystem: Ecosystem =
      purlInfo?.ecosystem || (comp.type === 'container' ? 'Docker' : 'npm');
    const name =
      purlInfo?.name ||
      (comp.group && comp.name ? `${comp.group}:${comp.name}` : comp.name || '');
    const version = purlInfo?.version || cleanSemver(comp.version || '');
    if (!name || !version) continue;

    const pkg: ParsedPackage = {
      id: uid('cdx'),
      ecosystem,
      name,
      version,
      rawVersion: comp.version || version,
      scope: comp.scope === 'optional' ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'cyclonedx-sbom',
    };
    const key = `${ecosystem}::${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      packages.push(pkg);
    }
    if (comp['bom-ref']) refToPkg.set(comp['bom-ref'], pkg);
    if (comp.purl) refToPkg.set(comp.purl, pkg);
  }

  for (const vuln of parsed.vulnerabilities || []) {
    if (artifacts.length >= MAX_PARSED_PACKAGES) break;
    const cveId = vuln.id ? String(vuln.id).toUpperCase() : undefined;
    const sevRaw = vuln.ratings?.[0]?.severity;
    const severity = sevRaw ? normalizeSeverity(sevRaw) : 'HIGH';
    const affects = vuln.affects || [];
    for (const aff of affects) {
      const matched = aff.ref ? refToPkg.get(aff.ref) : undefined;
      const fromPurl = !matched && aff.ref ? parsePurl(aff.ref) : null;
      const pkgName = matched?.name || fromPurl?.name || aff.ref || 'unknown-component';
      const eco: Ecosystem = matched?.ecosystem || fromPurl?.ecosystem || 'npm';
      const detectedVer = matched?.version || fromPurl?.version || '';
      const fixedVer = aff.versions?.find((v) => v.status === 'unaffected')?.version;

      artifacts.push({
        id: uid('cdxvex'),
        scanner: 'CycloneDX VEX',
        artifactName,
        packageName: pkgName,
        ecosystem: eco,
        detectedVersion: cleanSemver(detectedVer),
        cveId,
        fixedVersion: fixedVer ? cleanSemver(fixedVer) : undefined,
        severity,
        sourceFile: filename,
      });
    }
  }

  return { packages, artifacts };
}

// 16. SPDX 2.2/2.3 JSON SBOM parser (works 100% offline!)
export function parseSpdxSbom(content: string, filename = 'sbom.spdx.json'): ParsedPackage[] {
  const parsed = safeJsonObject<{
    packages?: Array<{
      name?: string;
      versionInfo?: string;
      externalRefs?: Array<{ referenceType?: string; referenceLocator?: string }>;
    }>;
  }>(content, 'SPDX SBOM');
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();

  for (const pkg of parsed.packages || []) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const purlRef = pkg.externalRefs?.find(
      (r) => r.referenceType?.toLowerCase() === 'purl' && r.referenceLocator
    )?.referenceLocator;
    const purlInfo = purlRef ? parsePurl(purlRef) : null;
    const ecosystem: Ecosystem = purlInfo?.ecosystem || inferEcosystem(pkg.name || '') || 'npm';
    const name = purlInfo?.name || pkg.name || '';
    const version = purlInfo?.version || cleanSemver(pkg.versionInfo || '');
    if (!name || !version) continue;

    const key = `${ecosystem}::${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    packages.push({
      id: uid('spdx'),
      ecosystem,
      name,
      version,
      rawVersion: pkg.versionInfo || version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'spdx-sbom',
    });
  }

  return packages;
}

// 21. CycloneDX XML SBOM + VEX parser (works 100% offline!)
export function parseCycloneDxXml(
  content: string,
  filename = 'bom.cdx.xml'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  assertSafeXmlInput(content);
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const refMap = new Map<string, ParsedPackage>();
  const seen = new Set<string>();

  let pos = 0;
  while (pos < content.length && packages.length < MAX_PARSED_PACKAGES) {
    const start = findXmlOpenTag(content, 'component', pos);
    if (start === -1) break;
    const end = content.indexOf('</component>', start);
    if (end === -1) break;
    const block = content.slice(start, end + '</component>'.length);
    pos = end + '</component>'.length;

    const openTagEnd = block.indexOf('>');
    const openTag = openTagEnd > 0 ? block.slice(0, openTagEnd) : '';
    const bomRef = extractXmlAttr(openTag, 'bom-ref');
    const purl = extractXmlTagText(block, 'purl');
    const purlInfo = purl ? parsePurl(purl) : null;
    const group = extractXmlTagText(block, 'group');
    const rawName = extractXmlTagText(block, 'name');
    const rawVer = extractXmlTagText(block, 'version');

    const ecosystem: Ecosystem = purlInfo?.ecosystem || 'npm';
    const name = purlInfo?.name || (group && rawName ? `${group}:${rawName}` : rawName);
    const version = purlInfo?.version || cleanSemver(rawVer);
    if (!name || !version) continue;

    const pkg: ParsedPackage = {
      id: uid('cdxxml'),
      ecosystem,
      name,
      version,
      rawVersion: rawVer || version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'cyclonedx-xml',
    };
    const key = `${ecosystem}::${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      packages.push(pkg);
    }
    if (bomRef) refMap.set(bomRef, pkg);
    if (purl) refMap.set(purl, pkg);
  }

  let vpos = 0;
  while (vpos < content.length && artifacts.length < MAX_PARSED_PACKAGES) {
    const start = findXmlOpenTag(content, 'vulnerability', vpos);
    if (start === -1) break;
    const end = content.indexOf('</vulnerability>', start);
    if (end === -1) break;
    const block = content.slice(start, end + '</vulnerability>'.length);
    vpos = end + '</vulnerability>'.length;

    const cveId = extractXmlTagText(block, 'id').toUpperCase();
    const severity = normalizeSeverity(extractXmlTagText(block, 'severity') || 'HIGH');
    const ref = extractXmlTagText(block, 'ref');
    const matched = ref ? refMap.get(ref) : undefined;
    const fromPurl = !matched && ref ? parsePurl(ref) : null;
    if (!cveId && !matched) continue;

    artifacts.push({
      id: uid('cdxxmlv'),
      scanner: 'CycloneDX VEX',
      artifactName: filename,
      packageName: matched?.name || fromPurl?.name || ref || 'unknown-component',
      ecosystem: matched?.ecosystem || fromPurl?.ecosystem || 'npm',
      detectedVersion: matched?.version || fromPurl?.version || '',
      cveId: cveId || undefined,
      severity,
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}
