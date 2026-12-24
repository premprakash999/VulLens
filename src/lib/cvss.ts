import { CVSS4_MACROVECTOR_SCORES } from '@/src/data/cvss4-macrovector';
import type { Severity } from '@/src/types/vulnlens';

export interface ParsedCvssResult {
  readonly version: '3.0' | '3.1' | '4.0';
  readonly score: number;
  readonly severity: Severity;
  readonly vector: string;
}

function severityFromScore(score: number): Severity {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

/**
 * Official FIRST.org CVSS v3.1 Roundup function (1 decimal place, ceiling via integer scaling).
 */
function roundupCvss31(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

const AV_31: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_31: Record<string, number> = { L: 0.77, H: 0.44 };
const PR_UNCHANGED_31: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED_31: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_31: Record<string, number> = { N: 0.85, R: 0.62 };
const CIA_31: Record<string, number> = { H: 0.56, L: 0.22, N: 0.0 };

function parseMetricsMap(vector: string): Record<string, string> {
  const map: Record<string, string> = {};
  const parts = vector.trim().split('/');
  for (let i = 1; i < parts.length; i++) {
    const [k, v] = parts[i].split(':');
    if (k && v) {
      map[k.toUpperCase()] = v.toUpperCase();
    }
  }
  return map;
}

function computeCvss3Base(vector: string, version: '3.0' | '3.1'): ParsedCvssResult | null {
  const m = parseMetricsMap(vector);
  const av = AV_31[m.AV];
  const ac = AC_31[m.AC];
  const ui = UI_31[m.UI];
  const scope = m.S;
  const c = CIA_31[m.C];
  const i = CIA_31[m.I];
  const a = CIA_31[m.A];

  if (
    av === undefined ||
    ac === undefined ||
    ui === undefined ||
    (scope !== 'U' && scope !== 'C') ||
    c === undefined ||
    i === undefined ||
    a === undefined
  ) {
    return null;
  }

  const prTable = scope === 'C' ? PR_CHANGED_31 : PR_UNCHANGED_31;
  const pr = prTable[m.PR];
  if (pr === undefined) return null;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  if (iss <= 0) {
    return { version, score: 0.0, severity: 'LOW', vector: vector.trim() };
  }

  const impact =
    scope === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  if (impact <= 0) {
    return { version, score: 0.0, severity: 'LOW', vector: vector.trim() };
  }

  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = scope === 'U' ? Math.min(impact + exploitability, 10) : Math.min(1.08 * (impact + exploitability), 10);
  const score = Number(roundupCvss31(raw).toFixed(1));

  return {
    version,
    score,
    severity: severityFromScore(score),
    vector: vector.trim(),
  };
}

// ---------------------------------------------------------------------------------------------
// CVSS v4.0: a port of the FIRST reference calculator (cvss_score.js, max_composed.js,
// max_severity.js; https://github.com/FIRSTdotorg/cvss-v4-calculator, BSD-2-Clause, see
// src/data/cvss4-macrovector.ts for the notice). Scores Base, Threat (E) and Environmental
// metrics; Supplemental metrics are validated but do not change the score.
// ---------------------------------------------------------------------------------------------

const CVSS4_VALUES: Readonly<Record<string, readonly string[]>> = {
  AV: ['N', 'A', 'L', 'P'],
  AC: ['L', 'H'],
  AT: ['N', 'P'],
  PR: ['N', 'L', 'H'],
  UI: ['N', 'P', 'A'],
  VC: ['H', 'L', 'N'],
  VI: ['H', 'L', 'N'],
  VA: ['H', 'L', 'N'],
  SC: ['H', 'L', 'N'],
  SI: ['H', 'L', 'N'],
  SA: ['H', 'L', 'N'],
  E: ['X', 'A', 'P', 'U'],
  CR: ['X', 'H', 'M', 'L'],
  IR: ['X', 'H', 'M', 'L'],
  AR: ['X', 'H', 'M', 'L'],
  MAV: ['X', 'N', 'A', 'L', 'P'],
  MAC: ['X', 'L', 'H'],
  MAT: ['X', 'N', 'P'],
  MPR: ['X', 'N', 'L', 'H'],
  MUI: ['X', 'N', 'P', 'A'],
  MVC: ['X', 'H', 'L', 'N'],
  MVI: ['X', 'H', 'L', 'N'],
  MVA: ['X', 'H', 'L', 'N'],
  MSC: ['X', 'H', 'L', 'N'],
  MSI: ['X', 'S', 'H', 'L', 'N'],
  MSA: ['X', 'S', 'H', 'L', 'N'],
  S: ['X', 'N', 'P'],
  AU: ['X', 'N', 'Y'],
  R: ['X', 'A', 'U', 'I'],
  V: ['X', 'D', 'C'],
  RE: ['X', 'L', 'M', 'H'],
  U: ['X', 'CLEAR', 'GREEN', 'AMBER', 'RED'],
};
const CVSS4_BASE = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'] as const;

/** Highest-severity vectors of each EQ level (max_composed.js). */
const MAX_COMPOSED: {
  readonly eq1: Readonly<Record<number, readonly string[]>>;
  readonly eq2: Readonly<Record<number, readonly string[]>>;
  readonly eq3: Readonly<Record<number, Readonly<Record<number, readonly string[]>>>>;
  readonly eq4: Readonly<Record<number, readonly string[]>>;
  readonly eq5: Readonly<Record<number, readonly string[]>>;
} = {
  eq1: {
    0: ['AV:N/PR:N/UI:N/'],
    1: ['AV:A/PR:N/UI:N/', 'AV:N/PR:L/UI:N/', 'AV:N/PR:N/UI:P/'],
    2: ['AV:P/PR:N/UI:N/', 'AV:A/PR:L/UI:P/'],
  },
  eq2: { 0: ['AC:L/AT:N/'], 1: ['AC:H/AT:N/', 'AC:L/AT:P/'] },
  eq3: {
    0: {
      0: ['VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/'],
      1: ['VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/', 'VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/'],
    },
    1: {
      0: ['VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/', 'VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/'],
      1: [
        'VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/',
        'VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/',
        'VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/',
        'VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/',
        'VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/',
      ],
    },
    2: { 1: ['VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/'] },
  },
  eq4: { 0: ['SC:H/SI:S/SA:S/'], 1: ['SC:H/SI:H/SA:H/'], 2: ['SC:L/SI:L/SA:L/'] },
  eq5: { 0: ['E:A/'], 1: ['E:P/'], 2: ['E:U/'] },
};

/** Depth of each MacroVector, +1 (max_severity.js). */
const MAX_SEVERITY = {
  eq1: [1, 4, 5],
  eq2: [1, 2],
  eq3eq6: [
    [7, 6],
    [8, 8],
    [Number.NaN, 10],
  ],
  eq4: [6, 5, 4],
} as const;

const LEVELS: Readonly<Record<string, Readonly<Record<string, number>>>> = {
  AV: { N: 0.0, A: 0.1, L: 0.2, P: 0.3 },
  PR: { N: 0.0, L: 0.1, H: 0.2 },
  UI: { N: 0.0, P: 0.1, A: 0.2 },
  AC: { L: 0.0, H: 0.1 },
  AT: { N: 0.0, P: 0.1 },
  VC: { H: 0.0, L: 0.1, N: 0.2 },
  VI: { H: 0.0, L: 0.1, N: 0.2 },
  VA: { H: 0.0, L: 0.1, N: 0.2 },
  SC: { H: 0.1, L: 0.2, N: 0.3 },
  SI: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  SA: { S: 0.0, H: 0.1, L: 0.2, N: 0.3 },
  CR: { H: 0.0, M: 0.1, L: 0.2 },
  IR: { H: 0.0, M: 0.1, L: 0.2 },
  AR: { H: 0.0, M: 0.1, L: 0.2 },
};
const DISTANCE_METRICS = ['AV', 'PR', 'UI', 'AC', 'AT', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA', 'CR', 'IR', 'AR'] as const;

/** Parses and validates a CVSS v4.0 vector; null if a metric is unknown, repeated, invalid or missing. */
function parseCvss4(vector: string): Record<string, string> | null {
  const parts = vector.split('/');
  if (parts[0] !== 'CVSS:4.0') return null;
  const selected: Record<string, string> = {};
  for (const part of parts.slice(1)) {
    const sep = part.indexOf(':');
    if (sep <= 0) return null;
    const key = part.slice(0, sep).toUpperCase();
    const value = part.slice(sep + 1).toUpperCase();
    const allowed = CVSS4_VALUES[key];
    if (!allowed || !allowed.includes(value) || key in selected) return null;
    selected[key] = value;
  }
  if (CVSS4_BASE.some((k) => !(k in selected))) return null;
  for (const key of Object.keys(CVSS4_VALUES)) selected[key] ??= 'X';
  return selected;
}

/** Effective value of a metric: modified (environmental) values win; E, CR, IR, AR default to worst case. */
function effective(selected: Record<string, string>, metric: string): string {
  const value = selected[metric];
  if (metric === 'E' && value === 'X') return 'A';
  if ((metric === 'CR' || metric === 'IR' || metric === 'AR') && value === 'X') return 'H';
  const modified = selected[`M${metric}`];
  if (modified !== undefined && modified !== 'X') return modified;
  return value;
}

function macroVector(selected: Record<string, string>): readonly [number, number, number, number, number, number] {
  const m = (k: string) => effective(selected, k);
  const av = m('AV');
  const pr = m('PR');
  const ui = m('UI');
  let eq1: number;
  if (av === 'N' && pr === 'N' && ui === 'N') eq1 = 0;
  else if ((av === 'N' || pr === 'N' || ui === 'N') && av !== 'P') eq1 = 1;
  else eq1 = 2;

  const eq2 = m('AC') === 'L' && m('AT') === 'N' ? 0 : 1;

  const vc = m('VC');
  const vi = m('VI');
  const va = m('VA');
  let eq3: number;
  if (vc === 'H' && vi === 'H') eq3 = 0;
  else if (vc === 'H' || vi === 'H' || va === 'H') eq3 = 1;
  else eq3 = 2;

  let eq4: number;
  if (m('MSI') === 'S' || m('MSA') === 'S') eq4 = 0;
  else if (m('SC') === 'H' || m('SI') === 'H' || m('SA') === 'H') eq4 = 1;
  else eq4 = 2;

  const e = m('E');
  const eq5 = e === 'A' ? 0 : e === 'P' ? 1 : 2;

  const eq6 = (m('CR') === 'H' && vc === 'H') || (m('IR') === 'H' && vi === 'H') || (m('AR') === 'H' && va === 'H') ? 0 : 1;

  return [eq1, eq2, eq3, eq4, eq5, eq6];
}

function metricFromMaxVector(metric: string, maxVector: string): string {
  const rest = maxVector.slice(maxVector.indexOf(`${metric}:`) + metric.length + 1);
  const slash = rest.indexOf('/');
  return slash > 0 ? rest.slice(0, slash) : rest;
}

function computeCvss4Score(selected: Record<string, string>): number {
  const m = (k: string) => effective(selected, k);
  if (['VC', 'VI', 'VA', 'SC', 'SI', 'SA'].every((k) => m(k) === 'N')) return 0;

  const [eq1, eq2, eq3, eq4, eq5, eq6] = macroVector(selected);
  const key = (...d: number[]) => d.join('');
  const score = (k: string): number => CVSS4_MACROVECTOR_SCORES[k] ?? Number.NaN;
  let value = score(key(eq1, eq2, eq3, eq4, eq5, eq6));

  // Score of the next lower MacroVector for each EQ (NaN when there is none).
  const lowerEq1 = score(key(eq1 + 1, eq2, eq3, eq4, eq5, eq6));
  const lowerEq2 = score(key(eq1, eq2 + 1, eq3, eq4, eq5, eq6));
  let lowerEq3Eq6: number;
  if (eq3 === 0 && eq6 === 0) {
    const left = score(key(eq1, eq2, eq3, eq4, eq5, eq6 + 1));
    const right = score(key(eq1, eq2, eq3 + 1, eq4, eq5, eq6));
    lowerEq3Eq6 = left > right ? left : right;
  } else if (eq3 === 1 && eq6 === 0) {
    lowerEq3Eq6 = score(key(eq1, eq2, eq3, eq4, eq5, eq6 + 1));
  } else if ((eq3 === 1 && eq6 === 1) || (eq3 === 0 && eq6 === 1)) {
    lowerEq3Eq6 = score(key(eq1, eq2, eq3 + 1, eq4, eq5, eq6));
  } else {
    lowerEq3Eq6 = score(key(eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1));
  }
  const lowerEq4 = score(key(eq1, eq2, eq3, eq4 + 1, eq5, eq6));
  const lowerEq5 = score(key(eq1, eq2, eq3, eq4, eq5 + 1, eq6));

  // Severity distance from a highest-severity vector of the same MacroVector.
  const maxVectors: string[] = [];
  for (const a of MAX_COMPOSED.eq1[eq1])
    for (const b of MAX_COMPOSED.eq2[eq2])
      for (const c of MAX_COMPOSED.eq3[eq3][eq6] ?? [])
        for (const d of MAX_COMPOSED.eq4[eq4]) for (const e of MAX_COMPOSED.eq5[eq5]) maxVectors.push(a + b + c + d + e);

  const distance: Record<string, number> = {};
  for (const maxVector of maxVectors) {
    for (const metric of DISTANCE_METRICS) {
      distance[metric] = LEVELS[metric][m(metric)] - LEVELS[metric][metricFromMaxVector(metric, maxVector)];
    }
    // The first max vector that is not exceeded by the scored vector is used.
    if (!DISTANCE_METRICS.some((metric) => distance[metric] < 0)) break;
  }

  const d = (k: string) => distance[k];
  const current = {
    eq1: d('AV') + d('PR') + d('UI'),
    eq2: d('AC') + d('AT'),
    eq3eq6: d('VC') + d('VI') + d('VA') + d('CR') + d('IR') + d('AR'),
    eq4: d('SC') + d('SI') + d('SA'),
  };
  const step = 0.1;
  const depth = {
    eq1: MAX_SEVERITY.eq1[eq1] * step,
    eq2: MAX_SEVERITY.eq2[eq2] * step,
    eq3eq6: MAX_SEVERITY.eq3eq6[eq3][eq6] * step,
    eq4: MAX_SEVERITY.eq4[eq4] * step,
  };

  let existing = 0;
  let total = 0;
  const add = (lower: number, part?: { current: number; depth: number }) => {
    const available = value - lower;
    if (Number.isNaN(available)) return;
    existing += 1;
    if (part) total += available * (part.current / part.depth);
  };
  add(lowerEq1, { current: current.eq1, depth: depth.eq1 });
  add(lowerEq2, { current: current.eq2, depth: depth.eq2 });
  add(lowerEq3Eq6, { current: current.eq3eq6, depth: depth.eq3eq6 });
  add(lowerEq4, { current: current.eq4, depth: depth.eq4 });
  add(lowerEq5); // EQ5 always contributes 0, but counts towards the mean.

  if (existing > 0) value -= total / existing;
  value = Math.min(10, Math.max(0, value));
  // Round half up to one decimal; the epsilon absorbs floating-point error (8.55 is 8.54999...).
  return Math.round(value * 10 + 1e-6) / 10;
}

function computeCvss4Base(vector: string): ParsedCvssResult | null {
  const selected = parseCvss4(vector);
  if (!selected) return null;
  const score = computeCvss4Score(selected);
  return { version: '4.0', score, severity: severityFromScore(score), vector };
}

/**
 * Parses a CVSS v3.0, v3.1, or v4.0 vector string into a numeric Base Score and Severity.
 * Returns null if the input is not a recognized CVSS vector.
 */
export function calculateCvssBaseScore(rawVector: string): ParsedCvssResult | null {
  if (typeof rawVector !== 'string') return null;
  const trimmed = rawVector.trim();
  if (trimmed.startsWith('CVSS:3.1/')) {
    return computeCvss3Base(trimmed, '3.1');
  }
  if (trimmed.startsWith('CVSS:3.0/')) {
    return computeCvss3Base(trimmed, '3.0');
  }
  if (trimmed.startsWith('CVSS:4.0/')) {
    return computeCvss4Base(trimmed);
  }
  return null;
}

/**
 * Short label saying where a finding's CVSS score came from, so an estimate is never mistaken for
 * a score computed from a vector.
 */
export function cvssSourceLabel(finding: {
  readonly cvssSource?: 'CVSS_VECTOR' | 'OSV_SCORE' | 'ESTIMATED';
  readonly cvssVector?: string;
}): string {
  if (finding.cvssSource === 'CVSS_VECTOR' && finding.cvssVector) {
    const version = /^CVSS:(\d\.\d)\//.exec(finding.cvssVector.trim())?.[1];
    return version ? `CVSS v${version}` : 'From vector';
  }
  if (finding.cvssSource === 'OSV_SCORE') return 'Score from advisory';
  return 'Estimated';
}
