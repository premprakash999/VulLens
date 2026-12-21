import owaspMapRaw from './owasp-cwe-map.json';
import javaSpringRaw from './java-spring.json';
import typescriptNodeRaw from './typescript-node.json';
import pythonApiRaw from './python-api.json';
import dockerfileRaw from './dockerfile.json';
import cloudIacRaw from './cloud-iac.json';
import goRaw from './go.json';
import rustRaw from './rust.json';
import dotnetRaw from './dotnet.json';
import ghaRaw from './github-actions.json';
import type { OwaspCategoryMapping, SecureCodingRule } from '@/src/types/vulnlens';

export const OWASP_CATEGORIES: OwaspCategoryMapping[] = owaspMapRaw.categories as OwaspCategoryMapping[];

export const SECURE_CODING_RULES: SecureCodingRule[] = [
  ...(javaSpringRaw.rules as SecureCodingRule[]),
  ...(typescriptNodeRaw.rules as SecureCodingRule[]),
  ...(pythonApiRaw.rules as SecureCodingRule[]),
  ...(dockerfileRaw.rules as SecureCodingRule[]),
  ...(cloudIacRaw.rules as SecureCodingRule[]),
  ...(goRaw.rules as SecureCodingRule[]),
  ...(rustRaw.rules as SecureCodingRule[]),
  ...(dotnetRaw.rules as SecureCodingRule[]),
  ...(ghaRaw.rules as SecureCodingRule[]),
];

const OWASP_ASVS_MAP: Record<string, string> = {
  'A01:2021': 'ASVS V4.1 / V12.3 (Access Control & File Containment)',
  'A02:2021': 'ASVS V3.5 / V6.2 (Token Verification & Cryptography)',
  'A03:2021': 'ASVS V5.3 (Output Encoding & Injection Prevention)',
  'A04:2021': 'ASVS V1.1 / V11.1 (Secure Architecture & DoS Bounds)',
  'A05:2021': 'ASVS V14.1 / V14.4 (Build, Deploy & HTTP Hardening)',
  'A06:2021': 'ASVS V14.2 (Dependency & Component Governance)',
  'A07:2021': 'ASVS V2.1 / V3.2 (Authentication & Session Integrity)',
  'A08:2021': 'ASVS V5.5 (Deserialization & Artifact Integrity)',
  'A09:2021': 'ASVS V7.1 (Log Content & Injection Prevention)',
  'A10:2021': 'ASVS V12.6 (SSRF Defense & Egress Allowlisting)',
};

export function mapOwaspToAsvs(owaspId: string): string {
  return OWASP_ASVS_MAP[owaspId] || 'ASVS V14.2 (Dependency Governance)';
}

export function mapCweToOwasp(cweIds: string[]): {
  owaspCategory: string;
  owaspName: string;
  owaspAsvs: string;
} {
  const normalized = cweIds.map((c) => c.toUpperCase().trim());
  for (const cwe of normalized) {
    const match = OWASP_CATEGORIES.find((cat) => cat.cwes.includes(cwe));
    if (match) {
      return {
        owaspCategory: match.id,
        owaspName: match.shortName,
        owaspAsvs: mapOwaspToAsvs(match.id),
      };
    }
  }
  return {
    owaspCategory: 'A06:2021',
    owaspName: 'Vulnerable Components',
    owaspAsvs: mapOwaspToAsvs('A06:2021'),
  };
}

export function findMatchingRule(params: {
  packageName?: string;
  cveId?: string;
  cweIds?: string[];
  ecosystem?: string;
}): SecureCodingRule | undefined {
  const pkgLower = (params.packageName || '').toLowerCase();
  const cveUpper = (params.cveId || '').toUpperCase();
  const cweSet = new Set((params.cweIds || []).map((c) => c.toUpperCase()));

  if (cveUpper) {
    const byCve = SECURE_CODING_RULES.find((r) =>
      r.relatedCves.some((c) => c.toUpperCase() === cveUpper)
    );
    if (byCve) return byCve;
  }

  if (pkgLower) {
    const byPkg = SECURE_CODING_RULES.find((r) =>
      r.relatedPackages.some((p) => {
        const pLower = p.toLowerCase();
        if (pkgLower === pLower) return true;
        // Word-boundary match (e.g. "node" matches "node:16-alpine" but not "nodemailer")
        const esc = pLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        return new RegExp(`(^|[\\s/:@_-])${esc}($|[\\s/:@_.-])`).test(pkgLower);
      })
    );
    if (byPkg) return byPkg;
  }

  const ecoLang =
    params.ecosystem === 'Maven'
      ? 'java-spring'
      : params.ecosystem === 'npm'
      ? 'typescript-node'
      : params.ecosystem === 'PyPI'
      ? 'python-api'
      : params.ecosystem === 'Docker'
      ? 'dockerfile'
      : params.ecosystem === 'Cloud / IaC'
      ? 'cloud-iac'
      : params.ecosystem === 'Go'
      ? 'go'
      : params.ecosystem === 'crates.io'
      ? 'rust'
      : params.ecosystem === 'NuGet'
      ? 'dotnet'
      : params.ecosystem === 'GitHub Actions'
      ? 'github-actions'
      : undefined;

  if (cweSet.size > 0) {
    const byCwe = SECURE_CODING_RULES.find(
      (r) => (!ecoLang || r.language === ecoLang) && cweSet.has(r.cweId.toUpperCase())
    );
    if (byCwe) return byCwe;
  }

  return undefined;
}
