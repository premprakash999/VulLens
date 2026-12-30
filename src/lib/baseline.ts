/**
 * Git-native Baseline & PR Delta engine (`.vulnlens-baseline.json`).
 *
 * Allows engineering teams adopting VulnLens on legacy repositories to snapshot existing
 * findings into a version-controlled baseline file and fail CI only on net-new vulnerabilities.
 */
import { safeJsonParse } from '@/src/lib/sanitize';
import type { CorrelatedFinding } from '@/src/types/vulnlens';

export const BASELINE_SCHEMA = 'vulnlens-baseline/v1' as const;

export interface BaselineEntry {
  readonly fingerprint: string;
  readonly cveId: string;
  readonly packageName: string;
  readonly ecosystem: string;
  readonly scope: 'runtime' | 'dev';
  readonly severity: string;
  readonly manifestVersion?: string;
}

export interface BaselineDocument {
  readonly schema: typeof BASELINE_SCHEMA;
  readonly generatedAt: string;
  readonly label?: string;
  readonly count: number;
  readonly entries: readonly BaselineEntry[];
}

export interface BaselineDeltaResult {
  readonly newFindings: CorrelatedFinding[];
  readonly baselinedFindings: CorrelatedFinding[];
  readonly resolvedFingerprints: string[];
}

/**
 * Deterministic, version-independent fingerprint for a finding so minor version bumps
 * that do not fix the CVE remain matched to the baseline entry.
 */
export function findingFingerprint(
  f: Pick<CorrelatedFinding, 'ecosystem' | 'packageName' | 'cveId' | 'scope'>
): string {
  return `${f.ecosystem}::${f.packageName.trim().toLowerCase()}::${f.cveId.trim().toUpperCase()}::${f.scope || 'runtime'}`;
}

export function buildBaselineDocument(
  findings: readonly CorrelatedFinding[],
  label?: string
): BaselineDocument {
  const byFp = new Map<string, BaselineEntry>();
  for (const f of findings) {
    const fp = findingFingerprint(f);
    if (!byFp.has(fp)) {
      byFp.set(fp, {
        fingerprint: fp,
        cveId: f.cveId,
        packageName: f.packageName,
        ecosystem: f.ecosystem,
        scope: f.scope,
        severity: f.severity,
        ...(f.manifestVersion ? { manifestVersion: f.manifestVersion } : {}),
      });
    }
  }
  const entries = [...byFp.values()].sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));
  return {
    schema: BASELINE_SCHEMA,
    generatedAt: new Date().toISOString(),
    ...(label ? { label } : {}),
    count: entries.length,
    entries,
  };
}

export function parseBaselineDocument(raw: string): BaselineDocument {
  const parsed = safeJsonParse<Record<string, unknown>>(raw);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Invalid baseline JSON: expected an object.');
  }
  const rawEntries = Array.isArray(parsed.entries) ? parsed.entries : null;
  if (!rawEntries) {
    throw new Error('Invalid baseline JSON: missing "entries" array.');
  }
  const seen = new Set<string>();
  const entries: BaselineEntry[] = [];
  for (const item of rawEntries.slice(0, 25_000)) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const cveId = typeof rec.cveId === 'string' ? rec.cveId.trim() : '';
    const packageName = typeof rec.packageName === 'string' ? rec.packageName.trim() : '';
    const ecosystem = typeof rec.ecosystem === 'string' ? rec.ecosystem.trim() : '';
    const scope = rec.scope === 'dev' ? 'dev' : 'runtime';
    const fp =
      typeof rec.fingerprint === 'string' && rec.fingerprint.trim()
        ? rec.fingerprint.trim()
        : cveId && packageName && ecosystem
        ? `${ecosystem}::${packageName.toLowerCase()}::${cveId.toUpperCase()}::${scope}`
        : '';
    if (!fp || seen.has(fp)) continue;
    seen.add(fp);
    entries.push({
      fingerprint: fp,
      cveId: cveId || fp.split('::')[2] || 'UNKNOWN',
      packageName: packageName || fp.split('::')[1] || 'unknown',
      ecosystem: ecosystem || fp.split('::')[0] || 'unknown',
      scope,
      severity: typeof rec.severity === 'string' ? rec.severity : 'MEDIUM',
      ...(typeof rec.manifestVersion === 'string' ? { manifestVersion: rec.manifestVersion } : {}),
    });
  }
  return {
    schema: BASELINE_SCHEMA,
    generatedAt: typeof parsed.generatedAt === 'string' ? parsed.generatedAt : new Date().toISOString(),
    ...(typeof parsed.label === 'string' ? { label: parsed.label } : {}),
    count: entries.length,
    entries,
  };
}

export function partitionFindingsByBaseline(
  findings: readonly CorrelatedFinding[],
  baseline: BaselineDocument
): BaselineDeltaResult {
  const baselineSet = new Set(baseline.entries.map((e) => e.fingerprint));
  const currentSet = new Set<string>();
  const newFindings: CorrelatedFinding[] = [];
  const baselinedFindings: CorrelatedFinding[] = [];

  for (const f of findings) {
    const fp = findingFingerprint(f);
    currentSet.add(fp);
    if (baselineSet.has(fp)) {
      baselinedFindings.push(f);
    } else {
      newFindings.push(f);
    }
  }

  const resolvedFingerprints = [...baselineSet].filter((fp) => !currentSet.has(fp));
  return { newFindings, baselinedFindings, resolvedFingerprints };
}
