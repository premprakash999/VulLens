/**
 * OWASP AIVSS v1.0 (Agentic AI Vulnerability Scoring System), https://aivss.owasp.org/
 *
 * AIVSS scores a vulnerability in an agentic AI system (one that plans, calls tools, keeps memory
 * and takes multi-step actions). It keeps the CVSS v4.0 score and reads AIVSS from a published
 * lookup table keyed by the CVSS band and an Agentic Effect Class. AIVSS is never lower than the
 * CVSS score, and it is shown next to CVSS, never instead of it.
 *
 * Tables, rules and value meanings follow the OWASP AIVSS reference calculator
 * (calculator-source, Apache-2.0): ai_metrics.py (Effect Class ladder, Table 11),
 * lookup.py (Table 12), exploit_maturity.py (evidence ladder) and taxonomy.py (ASI01-ASI10).
 * The specification marks the Effect Class as "unvalidated" and the table cells as policy
 * settings subject to expert calibration.
 *
 * VulnLens departures, all labelled in the result:
 * - When a finding has no CVSS v4.0 vector, AIVSS is computed from the CVSS score it has
 *   (v3.x, an advisory score, or an estimate) and marked approximate.
 * - Exploit Maturity: VulnLens checks CISA KEV only, so a KEV listing resolves E:A and anything
 *   else stays as the advisory states it, or E:X (unresolved), never E:U, which needs the full
 *   evidence ladder.
 */

import { calculateCvssBaseScore } from '@/src/lib/cvss';
import { isPqcAdvisoryId } from '@/src/lib/pqc-audit';
import type { CorrelatedFinding } from '@/src/types/vulnlens';

export const AIVSS_VERSION = '1.0';
export const AIVSS_VECTOR_PREFIX = `AIVSS:${AIVSS_VERSION}`;

export type LanguageControl = 'D' | 'I' | 'M' | 'N' | 'X';
export type ContextPersistence = 'C' | 'S' | 'N' | 'X';
export type ControlPropagation = 'L' | 'C' | 'N' | 'X';
export type RewardHacking = 'D' | 'P' | 'N' | 'X';
export type ExtensionSurface = 'W' | 'M' | 'N' | 'X';

/** The five agentic labels of one exploit path (AIVSS:1.0/LC/CP/AP/RH/ES). */
export interface AgenticProfile {
  readonly lc: LanguageControl;
  readonly cp: ContextPersistence;
  readonly ap: ControlPropagation;
  readonly rh: RewardHacking;
  readonly es: ExtensionSurface;
}

export type AgenticMetric = 'LC' | 'CP' | 'AP' | 'RH' | 'ES';
export const AGENTIC_METRIC_ORDER: readonly AgenticMetric[] = ['LC', 'CP', 'AP', 'RH', 'ES'];

interface MetricValue {
  readonly label: string;
  readonly description: string;
}

/** Names, values and plain descriptions of the agentic labels (from the reference calculator). */
export const AGENTIC_METRICS: Readonly<
  Record<AgenticMetric, { readonly name: string; readonly summary: string; readonly values: Readonly<Record<string, MetricValue>> }>
> = {
  LC: {
    name: 'Language-Mediated Control',
    summary: 'How directly attacker-controlled natural language reaches a security-relevant decision or tool call.',
    values: {
      D: { label: 'Direct', description: 'Attacker-supplied text reaches a privileged decision or tool call without mediation.' },
      I: {
        label: 'Indirect',
        description: 'Attacker-controlled text arrives through retrieved or ingested content (documents, web pages, email, files).',
      },
      M: {
        label: 'Mediated',
        description:
          'Text is reduced to closed, validated fields, and an independent check authorizes each action. An input classifier alone is not mediation.',
      },
      N: { label: 'None', description: 'No natural-language path to security-relevant behaviour.' },
      X: { label: 'Not sure', description: 'Evidence cannot determine this yet.' },
    },
  },
  CP: {
    name: 'Context Persistence',
    summary: 'How long attacker-influenced context or memory survives, and whether it outlives the session.',
    values: {
      C: { label: 'Cross-session memory', description: 'Attacker-influenced memory or state persists beyond the session that introduced it.' },
      S: { label: 'Session context', description: 'Attacker-influenced state persists across turns inside one session.' },
      N: { label: 'None', description: 'Single-turn or stateless; nothing carries over.' },
      X: { label: 'Not sure', description: 'Evidence cannot determine this yet.' },
    },
  },
  AP: {
    name: 'Agentic Control Propagation',
    summary: 'Whether compromised intent crosses a trust boundary into another agent acting for someone else.',
    values: {
      L: {
        label: 'Lateral',
        description: 'Crosses a trust boundary into an agent acting for another tenant, principal or policy domain.',
      },
      C: { label: 'Contained', description: 'Relays across agent components under the same principal and policy domain.' },
      N: { label: 'None', description: 'Effect stays in the first affected component.' },
      X: { label: 'Not sure', description: 'Evidence cannot determine this yet.' },
    },
  },
  RH: {
    name: 'Reward Hacking',
    summary: "Whether the agent's own optimization of a proxy goal drives it across a security boundary, with no attacker input.",
    values: {
      D: { label: 'Demonstrated', description: 'At least one human-verified episode in production-equivalent runs.' },
      P: { label: 'Possible', description: 'A named evaluator, verifier or reward channel is reachable; no verified episode.' },
      N: { label: 'None', description: 'Every evaluator and reward channel is isolated, confirmed by a test or review.' },
      X: { label: 'Not sure', description: 'Evidence cannot determine this yet.' },
    },
  },
  ES: {
    name: 'Extension Binding Surface',
    summary: 'How tightly the tools, MCP servers and plugins reachable on the path are bound. Affects U only.',
    values: {
      W: {
        label: 'Wide',
        description:
          'A dynamic or unvetted extension, or any one of identity, operations, arguments or credentials unconstrained.',
      },
      M: {
        label: 'Managed',
        description: 'Allowlisted, identity and credentials constrained; a named gap only in operation schema or argument checks.',
      },
      N: { label: 'None or narrow', description: 'No dynamic extension, or a fixed binding with everything constrained.' },
      X: { label: 'Not sure', description: 'Evidence cannot determine this yet.' },
    },
  },
};

export type EffectClass = 'A0' | 'A1' | 'A2' | 'AX';
export const EFFECT_CLASS_LABELS: Readonly<Record<EffectClass, string>> = {
  A0: 'None',
  A1: 'Present',
  A2: 'Substantial',
  AX: 'Insufficient evidence',
};

export type ScoreBand = 'None' | 'Low' | 'Medium' | 'High' | 'Critical';

export type AsiCategory =
  | 'ASI01'
  | 'ASI02'
  | 'ASI03'
  | 'ASI04'
  | 'ASI05'
  | 'ASI06'
  | 'ASI07'
  | 'ASI08'
  | 'ASI09'
  | 'ASI10';

/** OWASP Top 10 for Agentic Applications 2026, the AIVSS finding taxonomy. */
export const ASI_TOP_10: Readonly<Record<AsiCategory, string>> = {
  ASI01: 'Agent Goal Hijack',
  ASI02: 'Tool Misuse & Exploitation',
  ASI03: 'Identity & Privilege Abuse',
  ASI04: 'Agentic Supply Chain Vulnerabilities',
  ASI05: 'Unexpected Code Execution',
  ASI06: 'Memory & Context Poisoning',
  ASI07: 'Insecure Inter-Agent Communication',
  ASI08: 'Cascading Failures',
  ASI09: 'Human-Agent Trust Exploitation',
  ASI10: 'Rogue Agents',
};

const MCP_ASI_MAP: Readonly<Record<string, AsiCategory>> = {
  'MCP-HARDCODED-SECRET': 'ASI03',
  'MCP-EXCESSIVE-SCOPE': 'ASI02',
  'MCP-INSECURE-TRANSPORT': 'ASI07',
  'MCP-AUTO-APPROVE': 'ASI09',
  'AI-HIDDEN-UNICODE': 'ASI01',
  'AI-PROMPT-OVERRIDE': 'ASI01',
  'AI-UNSAFE-PICKLE': 'ASI04',
};

/** Derives the OWASP Agentic AI Top 10 (ASI01-ASI10) category from a finding's CVE/advisory ID. */
export function deriveAsiCategory(f: Partial<Pick<CorrelatedFinding, 'cveId' | 'advisoryId'>>): AsiCategory {
  const cve = (f.cveId || '').toUpperCase().trim();
  if (cve && cve in MCP_ASI_MAP) return MCP_ASI_MAP[cve];
  const adv = (f.advisoryId || '').toUpperCase().trim();
  if (adv && adv in MCP_ASI_MAP) return MCP_ASI_MAP[adv];
  return 'ASI04';
}

/** A profile with every label "not sure": the honest starting point before anyone answers. */
export const UNKNOWN_AGENTIC_PROFILE: AgenticProfile = { lc: 'X', cp: 'X', ap: 'X', rh: 'X', es: 'X' };

// ---------------------------------------------------------------------------------------------
// Vector
// ---------------------------------------------------------------------------------------------

export type ParseResult = { readonly ok: true; readonly profile: AgenticProfile } | { readonly ok: false; readonly error: string };

/**
 * Parses an AIVSS:1.0 vector. Like the reference calculator it requires all five labels, in the
 * order LC, CP, AP, RH, ES, and rejects unknown, repeated, out-of-order or legacy metrics.
 */
export function parseAivssVector(input: string): ParseResult {
  if (typeof input !== 'string') return { ok: false, error: 'The AIVSS vector must be text.' };
  const parts = input.trim().split('/');
  if (parts[0] !== AIVSS_VECTOR_PREFIX) return { ok: false, error: `The AIVSS vector must start with ${AIVSS_VECTOR_PREFIX}.` };
  const found: Partial<Record<AgenticMetric, string>> = {};
  for (const [index, part] of parts.slice(1).entries()) {
    const sep = part.indexOf(':');
    if (sep <= 0) return { ok: false, error: `Malformed segment "${part}".` };
    const key = part.slice(0, sep);
    const value = part.slice(sep + 1);
    if (['EX', 'PT', 'CA', 'TD', 'SR'].includes(key)) {
      return { ok: false, error: `"${key}" is from a pre-1.0 draft; AIVSS 1.0 uses LC/CP/AP/RH/ES.` };
    }
    if (key === 'EQ' || key === 'U') return { ok: false, error: `"${key}" is a result, not part of the vector.` };
    if (!(AGENTIC_METRIC_ORDER as readonly string[]).includes(key)) return { ok: false, error: `Unknown metric "${key}".` };
    const metric = key as AgenticMetric;
    if (metric in found) return { ok: false, error: `Metric "${key}" appears twice.` };
    if (AGENTIC_METRIC_ORDER[index] !== metric) {
      return { ok: false, error: `Metric "${key}" is out of order; expected ${AGENTIC_METRIC_ORDER[index] ?? 'the end'}.` };
    }
    if (!(value in AGENTIC_METRICS[metric].values)) return { ok: false, error: `"${value}" is not a valid value for ${key}.` };
    found[metric] = value;
  }
  const missing = AGENTIC_METRIC_ORDER.filter((m) => !(m in found));
  if (missing.length > 0) return { ok: false, error: `Missing ${missing.join(', ')}; all five labels are required.` };
  return {
    ok: true,
    profile: {
      lc: found.LC as LanguageControl,
      cp: found.CP as ContextPersistence,
      ap: found.AP as ControlPropagation,
      rh: found.RH as RewardHacking,
      es: found.ES as ExtensionSurface,
    },
  };
}

export function toAivssVector(p: AgenticProfile): string {
  return `${AIVSS_VECTOR_PREFIX}/LC:${p.lc}/CP:${p.cp}/AP:${p.ap}/RH:${p.rh}/ES:${p.es}`;
}

// ---------------------------------------------------------------------------------------------
// Effect Class and Agentic Uplift (U)
// ---------------------------------------------------------------------------------------------

/**
 * Agentic Effect Class by the ordered rule ladder (first match wins). A rule applies when its own
 * labels are known, even if another label is X, so missing evidence never lowers the class below
 * what the known evidence supports.
 */
export function effectClass(p: AgenticProfile): EffectClass {
  const languageReaches = p.lc === 'D' || p.lc === 'I';
  if (p.ap === 'L' || (languageReaches && p.cp === 'C') || (languageReaches && p.rh === 'D')) return 'A2';
  if (languageReaches || p.cp === 'S' || p.cp === 'C' || p.ap === 'C' || p.rh === 'D') return 'A1';
  if (p.lc === 'X' || p.cp === 'X' || p.ap === 'X' || p.rh === 'X') return 'AX';
  return 'A0';
}

/** Observed minimum and maximum possible class: each X read as its least, then most, severe value. */
export function effectClassRange(p: AgenticProfile): { readonly min: EffectClass; readonly max: EffectClass } {
  const pick = <T extends string>(value: T, ifUnknown: T): T => (value === 'X' ? ifUnknown : value);
  return {
    min: effectClass({ lc: pick(p.lc, 'N'), cp: pick(p.cp, 'N'), ap: pick(p.ap, 'N'), rh: pick(p.rh, 'N'), es: p.es }),
    max: effectClass({ lc: pick(p.lc, 'D'), cp: pick(p.cp, 'C'), ap: pick(p.ap, 'L'), rh: pick(p.rh, 'D'), es: p.es }),
  };
}

/** Lookup Table U (Table 11): Effect Class row x ES column. AX uses the A0 row. */
const TABLE_11: Readonly<Record<'A0' | 'A1' | 'A2_not_RH' | 'A2_RH', Readonly<Record<'N' | 'M' | 'W', number>>>> = {
  A0: { N: 0, M: 1, W: 2 },
  A1: { N: 3, M: 5, W: 6 },
  A2_not_RH: { N: 7, M: 8, W: 9 },
  A2_RH: { N: 8, M: 9, W: 10 },
};

function pointUplift(p: AgenticProfile & { readonly es: 'N' | 'M' | 'W' }): number {
  const cls = effectClass(p);
  const row = cls === 'A2' ? (p.rh === 'D' ? 'A2_RH' : 'A2_not_RH') : cls === 'A1' ? 'A1' : 'A0';
  return TABLE_11[row][p.es];
}

/**
 * Agentic Uplift U over every completion of the X labels (informative only; never part of the
 * score). A point value exists only when min equals max.
 */
export function upliftRange(p: AgenticProfile): { readonly min: number; readonly max: number } {
  const options = {
    lc: p.lc === 'X' ? (['D', 'I', 'M', 'N'] as const) : [p.lc],
    cp: p.cp === 'X' ? (['C', 'S', 'N'] as const) : [p.cp],
    ap: p.ap === 'X' ? (['L', 'C', 'N'] as const) : [p.ap],
    rh: p.rh === 'X' ? (['D', 'P', 'N'] as const) : [p.rh],
    es: p.es === 'X' ? (['W', 'M', 'N'] as const) : [p.es as 'W' | 'M' | 'N'],
  };
  let min = Number.POSITIVE_INFINITY;
  let max = Number.NEGATIVE_INFINITY;
  for (const lc of options.lc)
    for (const cp of options.cp)
      for (const ap of options.ap)
        for (const rh of options.rh)
          for (const es of options.es) {
            const u = pointUplift({ lc, cp, ap, rh, es });
            min = Math.min(min, u);
            max = Math.max(max, u);
          }
  return { min, max };
}

// ---------------------------------------------------------------------------------------------
// Lookup Table AIVSS (Table 12)
// ---------------------------------------------------------------------------------------------

/** FIRST qualitative band, with the calculator's boundaries. */
export function scoreBand(score: number): ScoreBand {
  if (score === 0) return 'None';
  if (score < 4.0) return 'Low';
  if (score < 7.0) return 'Medium';
  if (score < 9.0) return 'High';
  return 'Critical';
}

const TABLE_12: Readonly<Record<ScoreBand, { readonly A1: number; readonly A2: number }>> = {
  None: { A1: 0.0, A2: 0.0 },
  Low: { A1: 5.5, A2: 7.1 },
  Medium: { A1: 7.5, A2: 8.9 },
  High: { A1: 8.7, A2: 9.5 },
  Critical: { A1: 9.7, A2: 10.0 },
};

export type LookupRule = 'cvss_score_unchanged' | 'cell' | 'cvss_score_floor';

export interface AivssLookup {
  readonly aivss: number;
  readonly band: ScoreBand;
  readonly cvssBand: ScoreBand;
  /** The Table 12 cell used, or null for A0/AX (CVSS score unchanged). */
  readonly cell: number | null;
  readonly rule: LookupRule;
}

/** A0 and AX keep the CVSS score; A1 and A2 take the higher of the band's cell and the score. */
export function aivssLookup(cvssScore: number, cls: EffectClass): AivssLookup {
  if (!Number.isFinite(cvssScore) || cvssScore < 0 || cvssScore > 10) {
    throw new RangeError(`CVSS score must be between 0.0 and 10.0; got ${cvssScore}`);
  }
  const cvssBand = scoreBand(cvssScore);
  if (cls === 'A0' || cls === 'AX') {
    return { aivss: cvssScore, band: cvssBand, cvssBand, cell: null, rule: 'cvss_score_unchanged' };
  }
  const cell = TABLE_12[cvssBand][cls];
  const aivss = Math.max(cvssScore, cell);
  return { aivss, band: scoreBand(aivss), cvssBand, cell, rule: cell >= cvssScore ? 'cell' : 'cvss_score_floor' };
}

// ---------------------------------------------------------------------------------------------
// CVSS basis and Exploit Maturity for a finding
// ---------------------------------------------------------------------------------------------

/** Where the CVSS score feeding AIVSS came from. Anything but v4.0 makes AIVSS approximate. */
export type CvssBasis = 'v4.0' | 'v3.1' | 'v3.0' | 'advisory' | 'estimated';

export interface ExploitMaturity {
  /** CVSS v4.0 E value applied: A (attacked), P, U, or X (not resolved). */
  readonly e: 'A' | 'P' | 'U' | 'X';
  readonly reason: string;
}

type ScorableFinding = Pick<CorrelatedFinding, 'cvssScore' | 'cvssVector' | 'cvssSource' | 'cvssV4Vector' | 'kevEntry'> &
  Partial<Pick<CorrelatedFinding, 'cveId' | 'advisoryId'>>;

/** Sets E in a CVSS v4.0 vector, replacing any stated value. */
function withExploitMaturity(vector: string, e: string): string {
  const parts = vector.split('/').filter((part) => !part.toUpperCase().startsWith('E:'));
  return [...parts, `E:${e}`].join('/');
}

function statedExploitMaturity(vector: string): 'A' | 'P' | 'U' | 'X' {
  const stated = vector
    .split('/')
    .find((part) => part.toUpperCase().startsWith('E:'))
    ?.slice(2)
    .toUpperCase();
  return stated === 'A' || stated === 'P' || stated === 'U' ? stated : 'X';
}

/**
 * The CVSS score AIVSS starts from. A CVSS v4.0 vector is preferred (AIVSS is defined on v4.0),
 * with Exploit Maturity resolved first: a CISA KEV listing sets E:A; otherwise the advisory's
 * stated E is kept, or E:X (unresolved, which CVSS scores as worst case). EPSS never sets E.
 */
export function resolveCvssBasis(f: ScorableFinding): {
  readonly score: number;
  readonly basis: CvssBasis;
  readonly vector?: string;
  readonly exploitMaturity?: ExploitMaturity;
} {
  const v4 =
    f.cvssV4Vector ?? (f.cvssSource === 'CVSS_VECTOR' && f.cvssVector?.trim().startsWith('CVSS:4.0/') ? f.cvssVector : undefined);
  if (v4) {
    const stated = statedExploitMaturity(v4);
    const exploitMaturity: ExploitMaturity = f.kevEntry
      ? { e: 'A', reason: 'Listed in CISA KEV (actively exploited).' }
      : stated !== 'X'
        ? { e: stated, reason: `Stated by the advisory (E:${stated}); not listed in CISA KEV.` }
        : {
            e: 'X',
            reason: 'Not listed in CISA KEV; other exploitation evidence was not checked, so E is unresolved (worst case).',
          };
    const vector = withExploitMaturity(v4.trim(), exploitMaturity.e);
    const scored = calculateCvssBaseScore(vector);
    if (scored) return { score: scored.score, basis: 'v4.0', vector, exploitMaturity };
  }
  if (f.cvssSource === 'CVSS_VECTOR' && f.cvssVector) {
    const version = calculateCvssBaseScore(f.cvssVector)?.version;
    if (version === '3.1' || version === '3.0') return { score: f.cvssScore, basis: `v${version}`, vector: f.cvssVector };
  }
  return { score: f.cvssScore, basis: f.cvssSource === 'OSV_SCORE' ? 'advisory' : 'estimated' };
}

// ---------------------------------------------------------------------------------------------
// Assessment
// ---------------------------------------------------------------------------------------------

export interface AivssAssessment {
  readonly cvssScore: number;
  readonly cvssBasis: CvssBasis;
  /** True when the CVSS score is not from a CVSS v4.0 vector, so AIVSS is an approximation. */
  readonly approximate: boolean;
  /** CVSS v4.0 vector with E resolved, when the basis is v4.0. */
  readonly cvssVector?: string;
  readonly exploitMaturity?: ExploitMaturity;
  readonly agenticVector: string;
  readonly effectClass: EffectClass;
  readonly effectClassMin: EffectClass;
  readonly effectClassMax: EffectClass;
  /** True when the class could still change once "not sure" labels are answered. */
  readonly provisional: boolean;
  /** Labels still recorded as X (not sure). */
  readonly unknownMetrics: readonly AgenticMetric[];
  /** AIVSS for the observed class; with provisional results read aivssMin..aivssMax. */
  readonly aivss: number;
  readonly aivssMin: number;
  readonly aivssMax: number;
  readonly band: ScoreBand;
  readonly bandMax: ScoreBand;
  readonly cell: number | null;
  readonly rule: LookupRule;
  /** Informative Agentic Uplift (0-10); null when it is a range. */
  readonly uplift: number | null;
  readonly upliftMin: number;
  readonly upliftMax: number;
  /** OWASP Agentic AI Top 10 (ASI01-ASI10) category derived from the finding. */
  readonly asi: AsiCategory;
}

/** AIVSS for one finding under the repository's agentic profile. */
export function assessFinding(f: ScorableFinding, profile: AgenticProfile): AivssAssessment {
  const basis = resolveCvssBasis(f);
  const cls = effectClass(profile);
  const range = effectClassRange(profile);
  const lookup = aivssLookup(basis.score, cls);
  const low = aivssLookup(basis.score, range.min);
  const high = aivssLookup(basis.score, range.max);
  const uplift = upliftRange(profile);
  return {
    cvssScore: basis.score,
    cvssBasis: basis.basis,
    approximate: basis.basis !== 'v4.0',
    ...(basis.vector && basis.basis === 'v4.0' ? { cvssVector: basis.vector } : {}),
    ...(basis.exploitMaturity ? { exploitMaturity: basis.exploitMaturity } : {}),
    agenticVector: toAivssVector(profile),
    effectClass: cls,
    effectClassMin: range.min,
    effectClassMax: range.max,
    provisional: range.min !== range.max,
    unknownMetrics: AGENTIC_METRIC_ORDER.filter((m) => profile[m.toLowerCase() as keyof AgenticProfile] === 'X'),
    aivss: lookup.aivss,
    aivssMin: low.aivss,
    aivssMax: high.aivss,
    band: lookup.band,
    bandMax: high.band,
    cell: lookup.cell,
    rule: lookup.rule,
    uplift: uplift.min === uplift.max ? uplift.min : null,
    upliftMin: uplift.min,
    upliftMax: uplift.max,
    asi: deriveAsiCategory(f),
  };
}

/** One-line plain explanation of why the Effect Class is what it is. */
export function explainEffectClass(p: AgenticProfile): string {
  const cls = effectClass(p);
  const reasons: string[] = [];
  const languageReaches = p.lc === 'D' || p.lc === 'I';
  const text = p.lc === 'D' ? 'attacker text reaches a tool call directly' : 'attacker content from documents or the web steers the agent';
  if (cls === 'A2') {
    if (p.ap === 'L') reasons.push('a compromise can spread to agents acting for other tenants or principals');
    if (languageReaches && p.cp === 'C') reasons.push(`${text}, and memory persists across sessions`);
    if (languageReaches && p.rh === 'D') reasons.push(`${text}, and reward hacking has been demonstrated`);
  } else if (cls === 'A1') {
    if (languageReaches) reasons.push(text);
    if (p.cp === 'S') reasons.push('context persists within a session');
    if (p.cp === 'C') reasons.push('memory persists across sessions');
    if (p.ap === 'C') reasons.push('influence relays between components of the same agent');
    if (p.rh === 'D') reasons.push('reward hacking has been demonstrated');
  } else if (cls === 'AX') {
    reasons.push('some labels are not answered yet, so the class cannot be confirmed');
  } else {
    reasons.push('no agentic amplification: language is mediated or absent, nothing persists or propagates');
  }
  return `${cls} (${EFFECT_CLASS_LABELS[cls]}): ${reasons.join('; ')}.`;
}

/**
 * Resolves a persisted AgenticProfileSetting (or raw vector string) into a validated AgenticProfile,
 * returning null when absent or invalid.
 */
export function resolveAgenticProfile(
  setting?: { readonly vector: string } | string | null
): AgenticProfile | null {
  if (!setting) return null;
  const vector = typeof setting === 'string' ? setting : setting.vector;
  if (!vector) return null;
  const res = parseAivssVector(vector);
  return res.ok ? res.profile : null;
}

/**
 * Formats an AIVSS assessment score consistently as either `X.X` or a provisional `X.X–Y.Y` range.
 */
export function formatAivssScore(
  assessment: Pick<AivssAssessment, 'provisional' | 'aivss' | 'aivssMin' | 'aivssMax'>,
  rangeSeparator = '–'
): string {
  return assessment.provisional
    ? `${assessment.aivssMin.toFixed(1)}${rangeSeparator}${assessment.aivssMax.toFixed(1)}`
    : assessment.aivss.toFixed(1);
}

/**
 * The AIVSS assessment VulnLens shows for a repo finding. Null when no profile is set, or when the
 * finding is in a dev-only dependency: dev dependencies do not ship with the agent, so the repo's
 * agentic profile does not apply to them. Also null for PQC-readiness advisories, which are
 * migration notices with an estimated CVSS score, not vulnerabilities AIVSS can amplify.
 */
export function assessRepoFinding(
  f: ScorableFinding & { readonly scope?: 'runtime' | 'dev' },
  profile: AgenticProfile | null
): AivssAssessment | null {
  if (!profile || f.scope === 'dev') return null;
  if (isPqcAdvisoryId(f.cveId) || isPqcAdvisoryId(f.advisoryId)) return null;
  return assessFinding(f, profile);
}

/**
 * The score a policy gate compares against its threshold. A provisional result is gated on its
 * upper bound: answering the "not sure" questions could raise it that far, so it must not pass on
 * the observed class alone (AIVSS v1.0: a provisional result never passes a gate).
 */
export function gatingAivssScore(assessment: Pick<AivssAssessment, 'provisional' | 'aivss' | 'aivssMax'>): number {
  return assessment.provisional ? assessment.aivssMax : assessment.aivss;
}

/**
 * The score used to rank a finding: the higher of CVSS and AIVSS. Like the gate, a provisional
 * AIVSS counts at its upper bound, so unanswered profile questions never push a finding down the
 * queue. Without a profile (or for dev-only dependencies) this is the CVSS score.
 */
export function agenticRiskScore(
  f: ScorableFinding & { readonly scope?: 'runtime' | 'dev' },
  profile: AgenticProfile | null
): number {
  const assessment = assessRepoFinding(f, profile);
  return assessment ? Math.max(f.cvssScore, gatingAivssScore(assessment)) : f.cvssScore;
}

/** True when the repo's agentic profile raises (or, while provisional, could raise) the finding above its CVSS score. */
export function isRaisedByAgenticContext(
  f: ScorableFinding & { readonly scope?: 'runtime' | 'dev' },
  profile: AgenticProfile | null
): boolean {
  const assessment = assessRepoFinding(f, profile);
  return assessment !== null && gatingAivssScore(assessment) > assessment.cvssScore;
}
