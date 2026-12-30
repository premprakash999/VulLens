/**
 * Repo-checked-in OpenVEX / CycloneDX VEX Governance (`.vulnlens-vex.json`).
 *
 * Enables engineering and security teams to review and version-control risk waivers and
 * not-affected justifications via Git PRs, consumed identically by the CLI, GitHub Action,
 * and browser workbench.
 */
import { safeJsonParse, sanitizeTriageNotesMap } from '@/src/lib/sanitize';
import type {
  CorrelatedFinding,
  TriageNote,
  TriageStatus,
  VexJustification,
} from '@/src/types/vulnlens';

export const OPENVEX_CONTEXT = 'https://openvex.dev/ns/v0.2.0' as const;

export type OpenVexStatus = 'not_affected' | 'affected' | 'fixed' | 'under_investigation';

export interface OpenVexStatement {
  readonly vulnerability: { readonly name: string };
  readonly products: ReadonlyArray<{ readonly '@id': string }>;
  readonly status: OpenVexStatus;
  readonly justification?: string;
  readonly impact_statement?: string;
  readonly action_statement?: string;
  readonly timestamp?: string;
  readonly vulnlens?: {
    readonly triageStatus: TriageStatus;
    readonly owner?: string;
    readonly waiverExpiresAt?: string;
  };
}

export interface OpenVexDocument {
  readonly '@context': typeof OPENVEX_CONTEXT;
  readonly '@id': string;
  readonly author: string;
  readonly timestamp: string;
  readonly version: number;
  readonly statements: readonly OpenVexStatement[];
}

const TRIAGE_TO_OPENVEX: Readonly<Record<TriageStatus, OpenVexStatus>> = Object.freeze({
  OPEN: 'affected',
  IN_PROGRESS: 'under_investigation',
  MITIGATED: 'fixed',
  ACCEPTED_RISK: 'affected',
  FALSE_POSITIVE: 'not_affected',
});

const JUSTIFICATION_TO_OPENVEX: Readonly<Record<VexJustification, string>> = Object.freeze({
  code_not_present: 'vulnerable_code_not_present',
  code_not_reachable: 'vulnerable_code_not_in_execute_path',
  requires_configuration: 'vulnerable_code_cannot_be_controlled_by_adversary',
  requires_dependency: 'component_not_present',
  requires_environment: 'vulnerable_code_cannot_be_controlled_by_adversary',
  protected_by_compiler: 'inline_mitigations_already_exist',
  protected_at_runtime: 'inline_mitigations_already_exist',
  protected_at_perimeter: 'inline_mitigations_already_exist',
  protected_by_mitigating_control: 'inline_mitigations_already_exist',
});

const OPENVEX_TO_JUSTIFICATION: Readonly<Record<string, VexJustification>> = Object.freeze({
  vulnerable_code_not_present: 'code_not_present',
  vulnerable_code_not_in_execute_path: 'code_not_reachable',
  vulnerable_code_cannot_be_controlled_by_adversary: 'requires_configuration',
  component_not_present: 'requires_dependency',
  inline_mitigations_already_exist: 'protected_by_mitigating_control',
});

function purlForFinding(f: Pick<CorrelatedFinding, 'ecosystem' | 'packageName' | 'manifestVersion'>): string {
  const ecoMap: Record<string, string> = {
    npm: 'npm',
    PyPI: 'pypi',
    Maven: 'maven',
    Go: 'golang',
    'crates.io': 'cargo',
    NuGet: 'nuget',
    Packagist: 'composer',
    RubyGems: 'gem',
    Docker: 'docker',
  };
  const type = ecoMap[f.ecosystem] || 'generic';
  const name = f.ecosystem === 'Maven' ? f.packageName.replace(/:/g, '/') : f.packageName;
  return `pkg:${type}/${name}${f.manifestVersion ? `@${f.manifestVersion}` : ''}`;
}

/**
 * Exports all non-OPEN triage notes & waivers into an OpenVEX v0.2.0 document
 * suitable for committing as `.vulnlens-vex.json`.
 */
export function buildOpenVexDocument(
  findings: readonly CorrelatedFinding[],
  triageNotes: Readonly<Record<string, TriageNote>>,
  author = 'VulnLens Local Workbench'
): OpenVexDocument {
  const now = new Date().toISOString();
  const statements: OpenVexStatement[] = [];

  for (const f of findings) {
    const note = triageNotes[f.id];
    if (!note || note.status === 'OPEN') continue;
    const status = TRIAGE_TO_OPENVEX[note.status] ?? 'under_investigation';
    const justification =
      status === 'not_affected' && note.vexJustification
        ? JUSTIFICATION_TO_OPENVEX[note.vexJustification]
        : undefined;

    statements.push({
      vulnerability: { name: f.cveId },
      products: [{ '@id': purlForFinding(f) }],
      status,
      ...(justification ? { justification } : {}),
      ...(note.note ? { impact_statement: note.note } : {}),
      timestamp: note.updatedAt || now,
      vulnlens: {
        triageStatus: note.status,
        ...(note.owner ? { owner: note.owner } : {}),
        ...(note.waiverExpiresAt ? { waiverExpiresAt: note.waiverExpiresAt } : {}),
      },
    });
  }

  return {
    '@context': OPENVEX_CONTEXT,
    '@id': `https://vulnlens.local/vex/${now.slice(0, 10)}`,
    author,
    timestamp: now,
    version: 1,
    statements,
  };
}

function extractPkgNameFromPurl(purl: string): string {
  const clean = purl.split('?')[0].split('#')[0];
  const withoutScheme = clean.replace(/^pkg:[^/]+\//i, '');
  const withoutVer = withoutScheme.split('@')[0] || withoutScheme;
  return withoutVer.toLowerCase();
}

/**
 * Imports an OpenVEX v0.2.0 document (or CycloneDX VEX JSON) and maps matching statements
 * onto the current scan's `CorrelatedFinding[]` as validated `TriageNote` records.
 */
export function parseVexDocumentToTriageNotes(
  raw: string,
  findings: readonly CorrelatedFinding[]
): Record<string, TriageNote> {
  const parsed = safeJsonParse<Record<string, unknown>>(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid VEX JSON: expected an object.');
  }

  const rawNotes: Record<string, unknown> = {};
  const now = new Date().toISOString();

  // Format 1: OpenVEX v0.2.0 (`statements: [...]`)
  if (Array.isArray(parsed.statements)) {
    for (const stmt of parsed.statements.slice(0, 10_000)) {
      if (!stmt || typeof stmt !== 'object') continue;
      const s = stmt as Record<string, unknown>;
      const vuln = s.vulnerability as Record<string, unknown> | undefined;
      const cveId = typeof vuln?.name === 'string' ? vuln.name.trim().toUpperCase() : '';
      if (!cveId) continue;

      const products = Array.isArray(s.products) ? s.products : [];
      const pkgNames = new Set(
        products
          .map((p) => (p && typeof p === 'object' ? (p as Record<string, unknown>)['@id'] : ''))
          .filter((id): id is string => typeof id === 'string' && id.length > 0)
          .map(extractPkgNameFromPurl)
      );

      const meta = s.vulnlens && typeof s.vulnlens === 'object' ? (s.vulnlens as Record<string, unknown>) : null;
      let triageStatus: TriageStatus = 'OPEN';
      if (typeof meta?.triageStatus === 'string') {
        triageStatus = meta.triageStatus as TriageStatus;
      } else if (s.status === 'not_affected') {
        triageStatus = 'FALSE_POSITIVE';
      } else if (s.status === 'fixed') {
        triageStatus = 'MITIGATED';
      } else if (s.status === 'under_investigation') {
        triageStatus = 'IN_PROGRESS';
      } else if (s.status === 'affected') {
        triageStatus = 'ACCEPTED_RISK';
      }

      const vexJust =
        typeof s.justification === 'string' ? OPENVEX_TO_JUSTIFICATION[s.justification] : undefined;
      const noteText =
        typeof s.impact_statement === 'string'
          ? s.impact_statement
          : typeof s.action_statement === 'string'
          ? s.action_statement
          : '';

      for (const f of findings) {
        const matchesCve =
          f.cveId.toUpperCase() === cveId || f.aliases.some((a) => a.toUpperCase() === cveId);
        const matchesPkg =
          pkgNames.size === 0 || pkgNames.has(f.packageName.toLowerCase());
        if (!matchesCve || !matchesPkg) continue;

        rawNotes[f.id] = {
          findingId: f.id,
          status: triageStatus,
          note: noteText,
          owner: typeof meta?.owner === 'string' ? meta.owner : undefined,
          vexJustification: vexJust,
          waiverExpiresAt: typeof meta?.waiverExpiresAt === 'string' ? meta.waiverExpiresAt : undefined,
          updatedAt: typeof s.timestamp === 'string' ? s.timestamp : now,
        };
      }
    }
    return sanitizeTriageNotesMap(rawNotes);
  }

  // Format 2: CycloneDX VEX (`vulnerabilities: [...]`)
  if (Array.isArray(parsed.vulnerabilities)) {
    for (const v of parsed.vulnerabilities.slice(0, 10_000)) {
      if (!v || typeof v !== 'object') continue;
      const rec = v as Record<string, unknown>;
      const cveId = typeof rec.id === 'string' ? rec.id.trim().toUpperCase() : '';
      const analysis = rec.analysis && typeof rec.analysis === 'object' ? (rec.analysis as Record<string, unknown>) : null;
      if (!cveId || !analysis) continue;

      const state = typeof analysis.state === 'string' ? analysis.state : '';
      const triageStatus: TriageStatus =
        state === 'false_positive' || state === 'not_affected'
          ? 'FALSE_POSITIVE'
          : state === 'resolved' || state === 'resolved_with_pedigree'
          ? 'MITIGATED'
          : state === 'in_triage'
          ? 'IN_PROGRESS'
          : 'ACCEPTED_RISK';

      for (const f of findings) {
        if (f.cveId.toUpperCase() !== cveId) continue;
        rawNotes[f.id] = {
          findingId: f.id,
          status: triageStatus,
          note: typeof analysis.detail === 'string' ? analysis.detail : '',
          vexJustification:
            typeof analysis.justification === 'string' ? (analysis.justification as VexJustification) : undefined,
          updatedAt: now,
        };
      }
    }
    return sanitizeTriageNotesMap(rawNotes);
  }

  throw new Error('Unsupported VEX JSON format: expected OpenVEX "statements" or CycloneDX "vulnerabilities".');
}
