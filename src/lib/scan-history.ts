/**
 * Scan History, Posture Diff Engine, and Expiring-Waiver Governance Analyzer.
 *
 * Produces compact, bounded posture snapshots for IndexedDB `scan_history` storage
 * and computes deterministic new / fixed / persistent deltas plus waiver-expiry alerts.
 */
import type { CorrelatedFinding, Ecosystem, Severity, TriageNote } from '@/src/types/vulnlens';

export const MAX_FINGERPRINTS_PER_SCAN = 2000;

export interface ScanFindingFingerprint {
  readonly key: string;
  readonly cveId: string;
  readonly packageName: string;
  readonly ecosystem: Ecosystem;
  readonly severity: Severity;
  readonly cvssScore: number;
}

export interface ScanHistoryEntry {
  readonly id: string;
  readonly recordedAt: number;
  readonly isoTimestamp: string;
  readonly label: string;
  readonly signature: string;
  readonly documentCount: number;
  readonly packageCount: number;
  readonly totalFindings: number;
  readonly criticalCount: number;
  readonly highCount: number;
  readonly kevCount: number;
  readonly openCount: number;
  readonly mitigatedCount: number;
  readonly fingerprints: readonly ScanFindingFingerprint[];
}

export interface PostureDiffSummary {
  readonly hasBaseline: boolean;
  readonly baselineTimestamp: string | null;
  readonly newFindings: readonly ScanFindingFingerprint[];
  readonly fixedFindings: readonly ScanFindingFingerprint[];
  readonly persistentCount: number;
  readonly netDelta: number;
  readonly criticalDelta: number;
  readonly kevDelta: number;
}

export interface ExpiringWaiverAlert {
  readonly findingId: string;
  readonly cveId: string;
  readonly packageName: string;
  readonly status: TriageNote['status'];
  readonly waiverExpiresAt: string;
  readonly daysRemaining: number;
}

export interface WaiverGovernanceSummary {
  readonly expired: readonly ExpiringWaiverAlert[];
  readonly expiringSoon: readonly ExpiringWaiverAlert[];
}

export function findingPostureKey(
  item: Pick<CorrelatedFinding, 'ecosystem' | 'packageName' | 'cveId'>
): string {
  return `${item.ecosystem.trim().toLowerCase()}:${item.packageName.trim().toLowerCase()}:${item.cveId.trim().toUpperCase()}`;
}

function hashSignature(parts: readonly string[]): string {
  // Deterministic 32-bit FNV-1a digest for fast consecutive-snapshot deduplication
  let hash = 0x811c9dc5;
  const joined = parts.join('|');
  for (let i = 0; i < joined.length; i++) {
    hash ^= joined.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return `${parts.length}:${(hash >>> 0).toString(16).padStart(8, '0')}`;
}

export function buildScanHistoryEntry(params: {
  readonly findings: readonly CorrelatedFinding[];
  readonly triageNotes?: Readonly<Record<string, TriageNote>>;
  readonly documentCount: number;
  readonly packageCount: number;
  readonly label?: string;
  readonly nowMs?: number;
}): ScanHistoryEntry {
  const nowMs = params.nowMs ?? Date.now();
  const notes = params.triageNotes ?? {};

  let criticalCount = 0;
  let highCount = 0;
  let kevCount = 0;
  let openCount = 0;
  let mitigatedCount = 0;

  const dedupedFingerprints = new Map<string, ScanFindingFingerprint>();

  for (const f of params.findings) {
    if (f.severity === 'CRITICAL') criticalCount++;
    else if (f.severity === 'HIGH') highCount++;
    if (f.kevEntry) kevCount++;

    const status = notes[f.id]?.status ?? 'OPEN';
    if (status === 'MITIGATED' || status === 'ACCEPTED_RISK' || status === 'FALSE_POSITIVE') {
      mitigatedCount++;
    } else {
      openCount++;
    }

    const key = findingPostureKey(f);
    if (!dedupedFingerprints.has(key) && dedupedFingerprints.size < MAX_FINGERPRINTS_PER_SCAN) {
      dedupedFingerprints.set(key, {
        key,
        cveId: f.cveId.slice(0, 64),
        packageName: f.packageName.slice(0, 160),
        ecosystem: f.ecosystem,
        severity: f.severity,
        cvssScore: Number.isFinite(f.cvssScore) ? Number(f.cvssScore.toFixed(1)) : 0,
      });
    }
  }

  const fingerprints = [...dedupedFingerprints.values()].sort((a, b) =>
    a.key.localeCompare(b.key)
  );
  const signature = hashSignature([
    `open=${openCount}`,
    `mit=${mitigatedCount}`,
    ...fingerprints.map((fp) => `${fp.key}@${fp.cvssScore}`),
  ]);

  const randSuffix = Math.random().toString(36).slice(2, 8);
  return {
    id: `scan-${nowMs}-${randSuffix}`,
    recordedAt: nowMs,
    isoTimestamp: new Date(nowMs).toISOString(),
    label: (params.label?.trim() || `${params.documentCount} manifest(s)`).slice(0, 120),
    signature,
    documentCount: Math.max(0, Math.floor(params.documentCount)),
    packageCount: Math.max(0, Math.floor(params.packageCount)),
    totalFindings: params.findings.length,
    criticalCount,
    highCount,
    kevCount,
    openCount,
    mitigatedCount,
    fingerprints,
  };
}

export function areScanEntriesEquivalent(a: ScanHistoryEntry, b: ScanHistoryEntry): boolean {
  return (
    a.signature === b.signature &&
    a.totalFindings === b.totalFindings &&
    a.openCount === b.openCount &&
    a.mitigatedCount === b.mitigatedCount
  );
}

export function validateScanHistoryEntry(raw: unknown): ScanHistoryEntry | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.id !== 'string' ||
    !r.id ||
    typeof r.recordedAt !== 'number' ||
    !Number.isFinite(r.recordedAt) ||
    typeof r.isoTimestamp !== 'string' ||
    typeof r.signature !== 'string' ||
    !Array.isArray(r.fingerprints)
  ) {
    return null;
  }

  const fingerprints: ScanFindingFingerprint[] = [];
  for (const item of r.fingerprints.slice(0, MAX_FINGERPRINTS_PER_SCAN)) {
    if (!item || typeof item !== 'object') continue;
    const fp = item as Record<string, unknown>;
    if (
      typeof fp.key === 'string' &&
      typeof fp.cveId === 'string' &&
      typeof fp.packageName === 'string' &&
      typeof fp.ecosystem === 'string' &&
      typeof fp.severity === 'string'
    ) {
      fingerprints.push({
        key: fp.key.slice(0, 300),
        cveId: fp.cveId.slice(0, 64),
        packageName: fp.packageName.slice(0, 160),
        ecosystem: fp.ecosystem as Ecosystem,
        severity: fp.severity as Severity,
        cvssScore: typeof fp.cvssScore === 'number' && Number.isFinite(fp.cvssScore) ? fp.cvssScore : 0,
      });
    }
  }

  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? Math.max(0, Math.floor(v)) : 0);

  return {
    id: r.id.slice(0, 80),
    recordedAt: r.recordedAt,
    isoTimestamp: r.isoTimestamp.slice(0, 40),
    label: typeof r.label === 'string' ? r.label.slice(0, 120) : 'Workspace scan',
    signature: r.signature.slice(0, 64),
    documentCount: num(r.documentCount),
    packageCount: num(r.packageCount),
    totalFindings: num(r.totalFindings),
    criticalCount: num(r.criticalCount),
    highCount: num(r.highCount),
    kevCount: num(r.kevCount),
    openCount: num(r.openCount),
    mitigatedCount: num(r.mitigatedCount),
    fingerprints,
  };
}

export function diffScanPosture(
  baseline: ScanHistoryEntry | null | undefined,
  current: ScanHistoryEntry
): PostureDiffSummary {
  if (!baseline) {
    return {
      hasBaseline: false,
      baselineTimestamp: null,
      newFindings: [],
      fixedFindings: [],
      persistentCount: current.fingerprints.length,
      netDelta: 0,
      criticalDelta: 0,
      kevDelta: 0,
    };
  }

  const baselineMap = new Map(baseline.fingerprints.map((fp) => [fp.key, fp]));
  const currentMap = new Map(current.fingerprints.map((fp) => [fp.key, fp]));

  const newFindings: ScanFindingFingerprint[] = [];
  const fixedFindings: ScanFindingFingerprint[] = [];
  let persistentCount = 0;

  for (const [key, fp] of currentMap.entries()) {
    if (baselineMap.has(key)) persistentCount++;
    else newFindings.push(fp);
  }
  for (const [key, fp] of baselineMap.entries()) {
    if (!currentMap.has(key)) fixedFindings.push(fp);
  }

  newFindings.sort((a, b) => b.cvssScore - a.cvssScore);
  fixedFindings.sort((a, b) => b.cvssScore - a.cvssScore);

  return {
    hasBaseline: true,
    baselineTimestamp: baseline.isoTimestamp,
    newFindings,
    fixedFindings,
    persistentCount,
    netDelta: current.totalFindings - baseline.totalFindings,
    criticalDelta: current.criticalCount - baseline.criticalCount,
    kevDelta: current.kevCount - baseline.kevCount,
  };
}

export function findExpiringWaivers(
  findings: readonly CorrelatedFinding[],
  triageNotes: Readonly<Record<string, TriageNote>>,
  windowDays = 14,
  nowMs = Date.now()
): WaiverGovernanceSummary {
  const expired: ExpiringWaiverAlert[] = [];
  const expiringSoon: ExpiringWaiverAlert[] = [];
  const msPerDay = 24 * 60 * 60 * 1000;

  for (const f of findings) {
    const note = triageNotes[f.id];
    if (!note?.waiverExpiresAt) continue;
    if (note.status !== 'ACCEPTED_RISK' && note.status !== 'FALSE_POSITIVE' && note.status !== 'MITIGATED') {
      continue;
    }
    const expiryMs = Date.parse(`${note.waiverExpiresAt}T23:59:59Z`);
    if (!Number.isFinite(expiryMs)) continue;

    const daysRemaining = Math.ceil((expiryMs - nowMs) / msPerDay);
    const alert: ExpiringWaiverAlert = {
      findingId: f.id,
      cveId: f.cveId,
      packageName: f.packageName,
      status: note.status,
      waiverExpiresAt: note.waiverExpiresAt,
      daysRemaining,
    };

    if (expiryMs < nowMs) {
      expired.push(alert);
    } else if (daysRemaining <= windowDays) {
      expiringSoon.push(alert);
    }
  }

  expired.sort((a, b) => a.daysRemaining - b.daysRemaining);
  expiringSoon.sort((a, b) => a.daysRemaining - b.daysRemaining);
  return { expired, expiringSoon };
}
