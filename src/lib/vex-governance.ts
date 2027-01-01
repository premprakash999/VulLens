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

const PURL_TYPE_BY_ECOSYSTEM: Readonly<Record<string, string>> = Object.freeze({
  npm: 'npm',
  PyPI: 'pypi',
  Maven: 'maven',
  Go: 'golang',
  'crates.io': 'cargo',
  NuGet: 'nuget',
  Packagist: 'composer',
  RubyGems: 'gem',
  Docker: 'docker',
});

function purlForFinding(f: Pick<CorrelatedFinding, 'ecosystem' | 'packageName' | 'manifestVersion'>): string {
  const type = PURL_TYPE_BY_ECOSYSTEM[f.ecosystem] || 'generic';
  const name = f.ecosystem === 'Maven' ? f.packageName.replace(/:/g, '/') : f.packageName;
  // purl spec: the npm scope's leading "@" is percent-encoded so it is not read as the version separator.
  const encodedName = name.startsWith('@') ? `%40${name.slice(1)}` : name;
  return `pkg:${type}/${encodedName}${f.manifestVersion ? `@${encodeURIComponent(f.manifestVersion)}` : ''}`;
}

interface PurlRef {
  readonly type: string;
  readonly name: string;
  readonly version?: string;
}

/** Placeholder versions VulnLens writes when a package version is unknown. */
const UNKNOWN_VERSION_TOKENS = new Set(['', 'unknown', 'detected']);

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/**
 * Parses a package URL into type, normalized name and optional version. Accepts both the encoded
 * (`pkg:npm/%40scope/lib@1.0.0`) and the unencoded (`pkg:npm/@scope/lib@1.0.0`) scoped form.
 */
function parsePurl(purl: string): PurlRef | null {
  const clean = purl.trim().split('?')[0].split('#')[0];
  const m = /^pkg:([^/]+)\/(.+)$/i.exec(clean);
  if (!m) return null;
  const type = m[1].toLowerCase();
  let rest = m[2];
  let version: string | undefined;
  // The version separator is the last "@" that is not the first character (an npm scope).
  const at = rest.lastIndexOf('@');
  if (at > 0) {
    version = safeDecode(rest.slice(at + 1));
    rest = rest.slice(0, at);
  }
  let name = safeDecode(rest).toLowerCase();
  if (type === 'maven') name = name.replace(/\//g, ':');
  if (!name) return null;
  return { type, name, ...(version && !UNKNOWN_VERSION_TOKENS.has(version.toLowerCase()) ? { version } : {}) };
}

/**
 * True when a VEX product reference names this finding's package: same purl type (unless the
 * finding's ecosystem has no purl type), same name, and, when the reference pins a version, the same
 * version. An unversioned reference applies to every version of the package, as in OpenVEX.
 */
function purlMatchesFinding(
  ref: PurlRef,
  f: Pick<CorrelatedFinding, 'ecosystem' | 'packageName' | 'manifestVersion' | 'artifactVersion'>
): boolean {
  const expectedType = PURL_TYPE_BY_ECOSYSTEM[f.ecosystem];
  if (expectedType && ref.type !== expectedType) return false;
  if (ref.name !== f.packageName.trim().toLowerCase()) return false;
  if (!ref.version) return true;
  const findingVersion = (f.manifestVersion || f.artifactVersion || '').trim();
  return findingVersion !== '' && findingVersion.toLowerCase() === ref.version.trim().toLowerCase();
}

function findingMatchesId(f: Pick<CorrelatedFinding, 'cveId' | 'aliases'>, id: string): boolean {
  return f.cveId.toUpperCase() === id || (f.aliases ?? []).some((a) => a.toUpperCase() === id);
}

function collectIds(list: unknown): string[] {
  if (!Array.isArray(list)) return [];
  return list
    .map((p) => (p && typeof p === 'object' ? (p as Record<string, unknown>)['@id'] : ''))
    .filter((id): id is string => typeof id === 'string' && id.trim().length > 0);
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

const TRIAGE_STATUSES: ReadonlySet<string> = new Set(Object.keys(TRIAGE_TO_OPENVEX));

/**
 * Maps an OpenVEX status to a triage status. Only `not_affected` and `fixed` become waivers.
 * `affected` means the product is vulnerable, so it stays OPEN unless the statement carries
 * VulnLens metadata recording an explicit risk acceptance (which VulnLens exports as `affected`).
 * That metadata is honoured only when it agrees with the OpenVEX status, so it cannot turn an
 * `affected` statement into a false positive.
 */
function triageStatusFromOpenVex(status: unknown, metaStatus: unknown): TriageStatus | null {
  if (
    typeof metaStatus === 'string' &&
    TRIAGE_STATUSES.has(metaStatus) &&
    TRIAGE_TO_OPENVEX[metaStatus as TriageStatus] === status
  ) {
    return metaStatus as TriageStatus;
  }
  switch (status) {
    case 'not_affected':
      return 'FALSE_POSITIVE';
    case 'fixed':
      return 'MITIGATED';
    case 'under_investigation':
      return 'IN_PROGRESS';
    case 'affected':
      return 'OPEN';
    default:
      return null;
  }
}

/**
 * Maps a CycloneDX analysis state to a triage status. `exploitable` stays OPEN unless the response
 * records a deliberate decision not to fix (VulnLens exports risk acceptance that way).
 */
function triageStatusFromCycloneDx(state: unknown, response: unknown): TriageStatus | null {
  switch (state) {
    case 'false_positive':
    case 'not_affected':
      return 'FALSE_POSITIVE';
    case 'resolved':
    case 'resolved_with_pedigree':
      return 'MITIGATED';
    case 'in_triage':
      return 'IN_PROGRESS';
    case 'exploitable':
      return Array.isArray(response) && response.includes('will_not_fix') ? 'ACCEPTED_RISK' : 'OPEN';
    default:
      return null;
  }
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

      // A statement must name the packages it covers: the product itself or its subcomponents.
      // Without a usable package reference it is skipped rather than applied to every package.
      const products = Array.isArray(s.products) ? s.products : [];
      const refs = [
        ...collectIds(products),
        ...products.flatMap((p) =>
          p && typeof p === 'object' ? collectIds((p as Record<string, unknown>).subcomponents) : []
        ),
      ]
        .map(parsePurl)
        .filter((r): r is PurlRef => r !== null);
      if (refs.length === 0) continue;

      const meta = s.vulnlens && typeof s.vulnlens === 'object' ? (s.vulnlens as Record<string, unknown>) : null;
      const triageStatus = triageStatusFromOpenVex(s.status, meta?.triageStatus);
      // `affected` (OPEN) records no decision, so it must not overwrite an existing note.
      if (!triageStatus || triageStatus === 'OPEN') continue;

      const vexJust =
        typeof s.justification === 'string' ? OPENVEX_TO_JUSTIFICATION[s.justification] : undefined;
      const noteText =
        typeof s.impact_statement === 'string'
          ? s.impact_statement
          : typeof s.action_statement === 'string'
          ? s.action_statement
          : '';

      for (const f of findings) {
        if (!findingMatchesId(f, cveId)) continue;
        if (!refs.some((r) => purlMatchesFinding(r, f))) continue;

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

      // `affects[].ref` names the affected components (VulnLens writes purls there). Entries
      // without a purl reference are skipped rather than applied to every package with the CVE.
      const refs = (Array.isArray(rec.affects) ? rec.affects : [])
        .map((a) => (a && typeof a === 'object' ? (a as Record<string, unknown>).ref : ''))
        .filter((r): r is string => typeof r === 'string')
        .map(parsePurl)
        .filter((r): r is PurlRef => r !== null);
      if (refs.length === 0) continue;

      const triageStatus = triageStatusFromCycloneDx(analysis.state, analysis.response);
      if (!triageStatus || triageStatus === 'OPEN') continue;

      const detail = typeof analysis.detail === 'string' ? analysis.detail : '';
      const expiry = /Waiver expires: (\d{4}-\d{2}-\d{2})/.exec(detail)?.[1];

      for (const f of findings) {
        if (!findingMatchesId(f, cveId)) continue;
        if (!refs.some((r) => purlMatchesFinding(r, f))) continue;
        rawNotes[f.id] = {
          findingId: f.id,
          status: triageStatus,
          note: detail,
          vexJustification:
            typeof analysis.justification === 'string' ? (analysis.justification as VexJustification) : undefined,
          ...(expiry ? { waiverExpiresAt: expiry } : {}),
          updatedAt: now,
        };
      }
    }
    return sanitizeTriageNotesMap(rawNotes);
  }

  throw new Error('Unsupported VEX JSON format: expected OpenVEX "statements" or CycloneDX "vulnerabilities".');
}
