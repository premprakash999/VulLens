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
import agenticAiRaw from './agentic-ai.json';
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
  ...(agenticAiRaw.rules as SecureCodingRule[]),
];

const OWASP_ASVS_MAP: Record<string, string> = {
  // OWASP Top 10:2025 -> OWASP ASVS 5.0
  'A01:2025': 'ASVS 5.0 V8.1 / V5.2 / V1.3 (Authorization, File Containment & SSRF Defense)',
  'A02:2025': 'ASVS 5.0 V13.1 / V13.4 (Configuration & HTTP Hardening)',
  'A03:2025': 'ASVS 5.0 V15.1 / V15.2 (Component & Supply Chain Governance)',
  'A04:2025': 'ASVS 5.0 V11.1 / V12.1 (Cryptography & Secure Communication)',
  'A05:2025': 'ASVS 5.0 V1.2 / V2.1 (Output Encoding, Validation & Injection Prevention)',
  'A06:2025': 'ASVS 5.0 V15.2 / V2.2 (Secure Architecture & Business Logic Bounds)',
  'A07:2025': 'ASVS 5.0 V6.1 / V7.1 / V9.1 (Authentication, Sessions & Token Integrity)',
  'A08:2025': 'ASVS 5.0 V15.2 / V1.5 (Deserialization & Artifact Integrity)',
  'A09:2025': 'ASVS 5.0 V16.1 / V16.3 (Security Logging & Injection Prevention)',
  'A10:2025': 'ASVS 5.0 V16.5 (Error Handling & Fail-Closed Controls)',
  // Backward-compatible legacy OWASP Top 10:2021 keys mapped to ASVS 5.0
  'A01:2021': 'ASVS 5.0 V8.1 / V5.2 (Authorization & File Containment)',
  'A02:2021': 'ASVS 5.0 V11.1 / V12.1 (Cryptography & Secure Communication)',
  'A03:2021': 'ASVS 5.0 V1.2 / V2.1 (Output Encoding & Injection Prevention)',
  'A04:2021': 'ASVS 5.0 V15.2 / V2.2 (Secure Architecture & DoS Bounds)',
  'A05:2021': 'ASVS 5.0 V13.1 / V13.4 (Configuration & HTTP Hardening)',
  'A06:2021': 'ASVS 5.0 V15.1 / V15.2 (Component & Supply Chain Governance)',
  'A07:2021': 'ASVS 5.0 V6.1 / V7.1 (Authentication & Session Integrity)',
  'A08:2021': 'ASVS 5.0 V15.2 / V1.5 (Deserialization & Artifact Integrity)',
  'A09:2021': 'ASVS 5.0 V16.1 / V16.3 (Security Logging & Injection Prevention)',
  'A10:2021': 'ASVS 5.0 V1.3 / V12.1 (SSRF Defense & Egress Allowlisting)',
};

export function mapOwaspToAsvs(owaspId: string): string {
  return OWASP_ASVS_MAP[owaspId] || 'ASVS 5.0 V15.1 (Component & Supply Chain Governance)';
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
    owaspCategory: 'A03:2025',
    owaspName: 'Software Supply Chain Failures',
    owaspAsvs: mapOwaspToAsvs('A03:2025'),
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
