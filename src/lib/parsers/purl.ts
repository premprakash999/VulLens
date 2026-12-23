/** Package URL (purl) parsing and purl-type to ecosystem mapping. */
import { cleanSemver } from '@/src/lib/parsers/shared';
import type { Ecosystem } from '@/src/types/vulnlens';

// Shared PURL parser (pkg:<type>/<namespace>/<name>@<version>)
function mapPurlTypeToEcosystem(purlType: string): Ecosystem {
  switch (purlType.toLowerCase()) {
    case 'maven':
    case 'gav':
      return 'Maven';
    case 'npm':
      return 'npm';
    case 'pypi':
    case 'pip':
      return 'PyPI';
    case 'golang':
    case 'go':
    case 'gomod':
      return 'Go';
    case 'cargo':
    case 'crates.io':
      return 'crates.io';
    case 'nuget':
    case 'dotnet':
      return 'NuGet';
    case 'docker':
    case 'oci':
      return 'Docker';
    case 'deb':
    case 'debian':
    case 'ubuntu':
      return 'Debian';
    case 'apk':
    case 'alpine':
      return 'Alpine';
    default:
      return 'npm';
  }
}

export function parsePurl(
  purl: string
): { ecosystem: Ecosystem; name: string; version: string } | null {
  if (!purl || !purl.startsWith('pkg:')) return null;
  const noQuery = purl.split('?')[0].split('#')[0];
  const body = noQuery.slice(4);
  const slashIdx = body.indexOf('/');
  if (slashIdx <= 0) return null;
  const rawType = body.slice(0, slashIdx);
  const rest = body.slice(slashIdx + 1);
  const atIdx = rest.lastIndexOf('@');
  const rawNamePart = atIdx > 0 ? rest.slice(0, atIdx) : rest;
  const rawVersion = atIdx > 0 ? rest.slice(atIdx + 1) : '';
  let decodedName = rawNamePart;
  let decodedVer = rawVersion;
  try {
    decodedName = decodeURIComponent(rawNamePart);
    decodedVer = decodeURIComponent(rawVersion);
  } catch {
    // keep raw strings when malformed percent encoding
  }
  const ecosystem = mapPurlTypeToEcosystem(rawType);
  let name = decodedName;
  if (ecosystem === 'Maven') {
    const lastSlash = decodedName.lastIndexOf('/');
    if (lastSlash > 0) {
      name = `${decodedName.slice(0, lastSlash)}:${decodedName.slice(lastSlash + 1)}`;
    }
  }
  if (!name) return null;
  return {
    ecosystem,
    name,
    version: cleanSemver(decodedVer),
  };
}
