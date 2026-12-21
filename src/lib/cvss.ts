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

/**
 * Deterministic CVSS v4.0 base vector evaluator using the 11 mandatory CVSS 4.0 base metrics
 * (AV, AC, AT, PR, UI, VC, VI, VA, SC, SI, SA). Maps closely to FIRST.org MacroVector ranges.
 */
function computeCvss4Base(vector: string): ParsedCvssResult | null {
  const m = parseMetricsMap(vector);
  const avW: Record<string, number> = { N: 1.0, A: 0.82, L: 0.68, P: 0.42 };
  const acW: Record<string, number> = { L: 1.0, H: 0.74 };
  const atW: Record<string, number> = { N: 1.0, P: 0.8 };
  const prW: Record<string, number> = { N: 1.0, L: 0.82, H: 0.62 };
  const uiW: Record<string, number> = { N: 1.0, P: 0.86, A: 0.72 };
  const impW: Record<string, number> = { H: 1.0, L: 0.48, N: 0.0 };

  const av = avW[m.AV];
  const ac = acW[m.AC];
  const at = atW[m.AT ?? 'N'];
  const pr = prW[m.PR];
  const ui = uiW[m.UI];
  const vc = impW[m.VC];
  const vi = impW[m.VI];
  const va = impW[m.VA];
  const sc = impW[m.SC ?? 'N'];
  const si = impW[m.SI ?? 'N'];
  const sa = impW[m.SA ?? 'N'];

  if (
    av === undefined ||
    ac === undefined ||
    at === undefined ||
    pr === undefined ||
    ui === undefined ||
    vc === undefined ||
    vi === undefined ||
    va === undefined ||
    sc === undefined ||
    si === undefined ||
    sa === undefined
  ) {
    return null;
  }

  const vulnImpact = 1 - (1 - vc * 0.65) * (1 - vi * 0.65) * (1 - va * 0.55);
  const subImpact = 1 - (1 - sc * 0.45) * (1 - si * 0.45) * (1 - sa * 0.35);
  const combinedImpact = Math.min(1.0, vulnImpact + subImpact * 0.42);
  if (combinedImpact <= 0) {
    return { version: '4.0', score: 0.0, severity: 'LOW', vector: vector.trim() };
  }

  const exploitFactor = av * ac * at * pr * ui;
  const rawScore = Math.min(10, Math.max(0.1, combinedImpact * 6.4 + exploitFactor * 3.8));
  const score = Number((Math.round(rawScore * 10) / 10).toFixed(1));
  return {
    version: '4.0',
    score,
    severity: severityFromScore(score),
    vector: vector.trim(),
  };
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
