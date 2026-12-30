import {
  type AgenticProfile,
  agenticRiskScore,
  assessRepoFinding,
  formatAivssScore,
  resolveAgenticProfile,
} from '@/src/lib/aivss';
import { getNetworkAuditLog } from '@/src/lib/network-guard';
import type { SourceFetchStatus } from '@/src/lib/threat-radar';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  RadarVulnerability,
  TechStackProfile,
  TriageNote,
  UserRole,
} from '@/src/types/vulnlens';

export interface ExecutiveReportInput {
  readonly workspaceName?: string;
  readonly userRole: UserRole;
  readonly networkMode: NetworkMode;
  readonly intelligenceSource: IntelligenceSource;
  readonly alertCvssThreshold: number;
  readonly activeProfile?: TechStackProfile;
  readonly packages: ParsedPackage[];
  readonly findings: CorrelatedFinding[];
  readonly radarItems: RadarVulnerability[];
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly triageNotes: Record<string, TriageNote>;
  /** The repo's OWASP AIVSS v1.0 profile: when set, findings rank by the higher of CVSS and AIVSS. */
  readonly agenticProfile?: AgenticProfileSetting | null;
}

export interface ExecutiveOwaspRow {
  readonly owaspCategory: string;
  readonly owaspName: string;
  readonly owaspAsvs: string;
  readonly findingCount: number;
  readonly criticalOrHighCount: number;
  readonly kevCount: number;
  readonly samplePackages: string[];
}

export interface ExecutivePivotRow {
  readonly key: string;
  readonly label: string;
  readonly totalFindings: number;
  readonly criticalCount: number;
  readonly highCount: number;
  readonly mediumLowCount: number;
  readonly kevCount: number;
  readonly overdueCount: number;
  readonly quickFixCount: number;
  readonly avgAgingDays: number;
}

export function getFindingRepoSource(f: CorrelatedFinding): string {
  const manifest = f.manifestSource || f.artifactSource;
  const ci = f.vitRecord?.configurationItem;
  if (ci && manifest) return `${ci} (${manifest})`;
  if (manifest) return manifest;
  if (ci) return ci;
  return `${f.ecosystem} Workspace`;
}

export function getFindingVulnerabilityType(f: CorrelatedFinding): string {
  if (f.lifecycleState === 'BASE_IMAGE_RISK') return 'Container Base Image';
  if (f.lifecycleState === 'BUILD_DRIFT') return 'Build Drift (Stale Artifact)';
  if (f.scope === 'dev') return 'Dev / Test Dependency';
  if (f.lifecycleState === 'ACTIVE_VIT') return 'Runtime Dependency (Active VIT)';
  return 'Runtime Dependency (Pre-VIT)';
}

export interface ExecutiveSecurityReport {
  readonly schemaVersion: '1.1.0';
  readonly reportTitle: string;
  readonly generatedAt: string;
  readonly executionContext: {
    readonly workspaceName: string;
    readonly activeRole: UserRole;
    readonly networkMode: NetworkMode;
    readonly intelligenceSource: IntelligenceSource;
    readonly alertCvssThreshold: number;
    readonly techStackProfile: {
      readonly id: string;
      readonly name: string;
      readonly ecosystems: string[];
    };
    readonly radarLastSyncedAt: string | null;
    readonly feedStatuses: Array<{
      readonly source: string;
      readonly state: string;
      readonly count: number;
      readonly detail: string;
    }>;
  };
  readonly executiveSummary: {
    readonly postureScore: number;
    readonly riskGrade: 'A' | 'B' | 'C' | 'D' | 'F';
    readonly riskRating: 'LOW' | 'MODERATE' | 'ELEVATED' | 'HIGH' | 'CRITICAL';
    readonly totalPackagesScanned: number;
    readonly runtimePackagesScanned: number;
    readonly runtimeCleanPosturePct: number;
    readonly totalFindings: number;
    readonly thresholdBreaches: number;
    readonly severityBreakdown: {
      readonly CRITICAL: number;
      readonly HIGH: number;
      readonly MEDIUM: number;
      readonly LOW: number;
    };
    readonly lifecycleBreakdown: {
      readonly PREDICTED_EARLY: number;
      readonly ACTIVE_VIT: number;
      readonly BUILD_DRIFT: number;
      readonly BASE_IMAGE_RISK: number;
    };
    readonly cisaKevCount: number;
    readonly ransomwareLinkedCount: number;
    readonly slaOverdueCount: number;
    readonly avgAgingDays: number;
    readonly maxAgingDays: number;
    readonly linkedSecureCodeGuides: number;
  };
  readonly repoBreakdown: ExecutivePivotRow[];
  readonly vulnerabilityTypeBreakdown: ExecutivePivotRow[];
  readonly ecosystemBreakdown: ExecutivePivotRow[];
  readonly teamBacklogSummary: Array<{
    readonly assignmentGroup: string;
    readonly totalFindings: number;
    readonly criticalOrHighCount: number;
    readonly kevCount: number;
    readonly overdueCount: number;
    readonly quickFixCount: number;
    readonly avgAgingDays: number;
  }>;
  readonly effortBreakdown: {
    readonly quickPatch: number;
    readonly ciRebuild: number;
    readonly baseImageUpgrade: number;
    readonly majorUpgrade: number;
    readonly manualReview: number;
  };
  readonly owaspBreakdown: ExecutiveOwaspRow[];
  readonly prioritizedRemediationQueue: Array<{
    readonly rank: number;
    readonly cveId: string;
    readonly advisoryId: string;
    readonly packageName: string;
    readonly ecosystem: string;
    readonly repoSource: string;
    readonly vulnerabilityType: string;
    readonly scope: 'runtime' | 'dev';
    readonly severity: string;
    readonly cvssScore: number;
    /** OWASP AIVSS v1.0 score (`X.X`, or `X.X-Y.Y` while provisional); null without a profile or for dev-only dependencies. */
    readonly aivssScore: string | null;
    readonly aivssEffectClass: string | null;
    readonly epssScorePct: number | null;
    readonly lifecycleState: string;
    readonly isCisaKev: boolean;
    readonly kevDueDate: string | null;
    readonly ransomwareCampaignUse: string | null;
    readonly currentVersion: string;
    readonly artifactVersion: string | null;
    readonly fixedVersion: string;
    readonly fixEffort: string;
    readonly firstFoundAt: string | null;
    readonly agingDays: number;
    readonly slaDueDate: string | null;
    readonly slaDaysRemaining: number | null;
    readonly owaspCategory: string;
    readonly owaspAsvs: string;
    readonly cweIds: string[];
    readonly serviceNowVit: string | null;
    readonly assignmentGroup: string | null;
    readonly triageStatus: string;
    readonly triageOwner: string | null;
    readonly triageNote: string | null;
    readonly summary: string;
  }>;
  readonly globalThreatRadarSnapshot: {
    readonly totalAdvisoriesInProfile: number;
    readonly criticalInProfile: number;
    readonly kevInProfile: number;
    readonly advisories: Array<{
      readonly cveId: string;
      readonly advisoryId: string;
      readonly source: string;
      readonly ecosystem: string;
      readonly packageName: string;
      readonly severity: string;
      readonly cvssScore: number;
      readonly epssScorePct: number;
      readonly isCisaKev: boolean;
      readonly affectedRange: string;
      readonly fixedVersion: string;
      readonly publishedAt: string;
      readonly summary: string;
    }>;
  };
  readonly privacyAndAuditAttestation: {
    readonly zeroBackendVerified: true;
    readonly zeroCredentialsVerified: true;
    readonly networkMode: NetworkMode;
    readonly totalOutboundBytesLogged: number;
    readonly allowedRequestsCount: number;
    readonly blockedRequestsCount: number;
    readonly statement: string;
  };
}

const ROLE_LABELS: Readonly<Record<UserRole, string>> = {
  dev: 'Developer',
  architect: 'Solutions Architect',
  po: 'Product Owner',
  manager: 'Engineering Manager',
  seceng: 'Security Engineer',
};

function cleanText(value: unknown, maxLen = 280): string {
  const raw = value == null ? '' : String(value);
  const normalized = raw
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/g, '')
    .replace(/→/g, '->')
    .replace(/≥/g, '>=')
    .replace(/≤/g, '<=')
    .replace(/[·•]/g, '|')
    .replace(/[—–]/g, '-')
    .replace(/[“”]/g, '"')
    .replace(/[‘’]/g, "'")
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (normalized.length <= maxLen) return normalized;
  return `${normalized.slice(0, maxLen - 3)}...`;
}

function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

function sortFindingsByRisk(
  findings: CorrelatedFinding[],
  profile: AgenticProfile | null = null
): CorrelatedFinding[] {
  const score = new Map(findings.map((f) => [f, agenticRiskScore(f, profile)]));
  return [...findings].sort((a, b) => {
    const aKev = a.kevEntry ? 1 : 0;
    const bKev = b.kevEntry ? 1 : 0;
    if (bKev !== aKev) return bKev - aKev;
    const aScore = score.get(a) ?? a.cvssScore;
    const bScore = score.get(b) ?? b.cvssScore;
    if (bScore !== aScore) return bScore - aScore;
    if (b.cvssScore !== a.cvssScore) return b.cvssScore - a.cvssScore;
    const aEpss = a.epssScore ?? 0;
    const bEpss = b.epssScore ?? 0;
    if (bEpss !== aEpss) return bEpss - aEpss;
    return (b.agingDays ?? 0) - (a.agingDays ?? 0);
  });
}

function sortRadarByRisk(items: RadarVulnerability[]): RadarVulnerability[] {
  return [...items].sort((a, b) => {
    const aKev = a.kevEntry ? 1 : 0;
    const bKev = b.kevEntry ? 1 : 0;
    if (bKev !== aKev) return bKev - aKev;
    if (b.cvssScore !== a.cvssScore) return b.cvssScore - a.cvssScore;
    return b.epssScore - a.epssScore;
  });
}

function computeRiskPosture(
  findings: CorrelatedFinding[],
  slaOverdueCount: number
): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  rating: 'LOW' | 'MODERATE' | 'ELEVATED' | 'HIGH' | 'CRITICAL';
} {
  if (findings.length === 0) {
    return { score: 100, grade: 'A', rating: 'LOW' };
  }
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const kevCount = findings.filter((f) => Boolean(f.kevEntry)).length;
  const driftCount = findings.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length;

  const penalty =
    kevCount * 14 +
    criticalCount * 10 +
    highCount * 5 +
    mediumCount * 2 +
    slaOverdueCount * 6 +
    driftCount * 4;

  const score = Math.max(8, Math.min(100, 100 - penalty));
  const grade: 'A' | 'B' | 'C' | 'D' | 'F' =
    score >= 90 ? 'A' : score >= 78 ? 'B' : score >= 62 ? 'C' : score >= 45 ? 'D' : 'F';
  const rating: 'LOW' | 'MODERATE' | 'ELEVATED' | 'HIGH' | 'CRITICAL' =
    kevCount > 0 || score < 45
      ? 'CRITICAL'
      : score < 62
      ? 'HIGH'
      : score < 78
      ? 'ELEVATED'
      : score < 90
      ? 'MODERATE'
      : 'LOW';

  return { score, grade, rating };
}

export function buildExecutiveSecurityReport(
  input: ExecutiveReportInput
): ExecutiveSecurityReport {
  const generatedAt = new Date().toISOString();
  const agentic = resolveAgenticProfile(input.agenticProfile);
  const sortedFindings = sortFindingsByRisk(input.findings, agentic);
  const sortedRadar = sortRadarByRisk(input.radarItems);

  const runtimePackages = input.packages.filter((p) => p.scope === 'runtime');
  const runtimeFindings = input.findings.filter((f) => f.scope === 'runtime');
  const vulnRuntimeNames = new Set(runtimeFindings.map((f) => f.packageName));
  const runtimeCleanPosturePct =
    runtimePackages.length > 0
      ? Math.max(
          0,
          Math.round(
            ((runtimePackages.length - vulnRuntimeNames.size) / runtimePackages.length) * 100
          )
        )
      : 100;

  const severityBreakdown = {
    CRITICAL: input.findings.filter((f) => f.severity === 'CRITICAL').length,
    HIGH: input.findings.filter((f) => f.severity === 'HIGH').length,
    MEDIUM: input.findings.filter((f) => f.severity === 'MEDIUM').length,
    LOW: input.findings.filter((f) => f.severity === 'LOW').length,
  };

  const lifecycleBreakdown = {
    PREDICTED_EARLY: input.findings.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length,
    ACTIVE_VIT: input.findings.filter((f) => f.lifecycleState === 'ACTIVE_VIT').length,
    BUILD_DRIFT: input.findings.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length,
    BASE_IMAGE_RISK: input.findings.filter((f) => f.lifecycleState === 'BASE_IMAGE_RISK').length,
  };

  const cisaKevCount = input.findings.filter((f) => Boolean(f.kevEntry)).length;
  const ransomwareLinkedCount = input.findings.filter(
    (f) => f.kevEntry?.knownRansomwareCampaignUse === 'Known'
  ).length;
  const slaOverdueCount = input.findings.filter(
    (f) => typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0
  ).length;
  const thresholdBreaches = input.findings.filter(
    (f) => f.cvssScore >= input.alertCvssThreshold || Boolean(f.kevEntry)
  ).length;

  const ages = input.findings.map((f) => f.agingDays ?? 0);
  const avgAgingDays =
    ages.length > 0 ? Math.round(ages.reduce((acc, v) => acc + v, 0) / ages.length) : 0;
  const maxAgingDays = ages.length > 0 ? Math.max(...ages) : 0;
  const linkedSecureCodeGuides = input.findings.filter((f) => Boolean(f.matchedRuleId)).length;

  const posture = computeRiskPosture(input.findings, slaOverdueCount);

  // OWASP Top 10 grouped summary
  const owaspMap = new Map<
    string,
    {
      owaspCategory: string;
      owaspName: string;
      owaspAsvs: string;
      findingCount: number;
      criticalOrHighCount: number;
      kevCount: number;
      pkgs: Set<string>;
    }
  >();

  for (const f of sortedFindings) {
    const key = f.owaspCategory || 'A03:2025';
    const existing = owaspMap.get(key) || {
      owaspCategory: key,
      owaspName: f.owaspName || 'Software Supply Chain Failures',
      owaspAsvs: f.owaspAsvs || 'ASVS 5.0 V15.1',
      findingCount: 0,
      criticalOrHighCount: 0,
      kevCount: 0,
      pkgs: new Set<string>(),
    };
    existing.findingCount += 1;
    if (f.severity === 'CRITICAL' || f.severity === 'HIGH') {
      existing.criticalOrHighCount += 1;
    }
    if (f.kevEntry) {
      existing.kevCount += 1;
    }
    existing.pkgs.add(f.packageName);
    owaspMap.set(key, existing);
  }

  const owaspBreakdown: ExecutiveOwaspRow[] = Array.from(owaspMap.values())
    .sort((a, b) => b.findingCount - a.findingCount)
    .map((entry) => ({
      owaspCategory: entry.owaspCategory,
      owaspName: entry.owaspName,
      owaspAsvs: entry.owaspAsvs,
      findingCount: entry.findingCount,
      criticalOrHighCount: entry.criticalOrHighCount,
      kevCount: entry.kevCount,
      samplePackages: Array.from(entry.pkgs).slice(0, 4),
    }));

  // Team / Assignment Group SLA rollup + Remediation Effort Mix
  const teamMap = new Map<
    string,
    {
      total: number;
      critHigh: number;
      kevCount: number;
      overdueCount: number;
      quickFixCount: number;
      ageSum: number;
    }
  >();
  const effortBreakdown = {
    quickPatch: 0,
    ciRebuild: 0,
    baseImageUpgrade: 0,
    majorUpgrade: 0,
    manualReview: 0,
  };

  for (const f of sortedFindings) {
    const note = input.triageNotes[f.id];
    const group = note?.owner || f.vitRecord?.assignmentGroup || 'Unassigned / Pre-VIT';
    const entry = teamMap.get(group) || {
      total: 0,
      critHigh: 0,
      kevCount: 0,
      overdueCount: 0,
      quickFixCount: 0,
      ageSum: 0,
    };
    entry.total += 1;
    if (f.severity === 'CRITICAL' || f.severity === 'HIGH') entry.critHigh += 1;
    if (f.kevEntry) entry.kevCount += 1;
    if (typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0) entry.overdueCount += 1;
    if (f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild') entry.quickFixCount += 1;
    entry.ageSum += f.agingDays ?? 0;
    teamMap.set(group, entry);

    if (f.fixEffort === 'Quick Patch') effortBreakdown.quickPatch += 1;
    else if (f.fixEffort === 'CI Rebuild') effortBreakdown.ciRebuild += 1;
    else if (f.fixEffort === 'Base Image Upgrade') effortBreakdown.baseImageUpgrade += 1;
    else if (f.fixEffort === 'Major Upgrade') effortBreakdown.majorUpgrade += 1;
    else effortBreakdown.manualReview += 1;
  }

  const teamBacklogSummary = Array.from(teamMap.entries())
    .map(([assignmentGroup, data]) => ({
      assignmentGroup,
      totalFindings: data.total,
      criticalOrHighCount: data.critHigh,
      kevCount: data.kevCount,
      overdueCount: data.overdueCount,
      quickFixCount: data.quickFixCount,
      avgAgingDays: data.total > 0 ? Math.round(data.ageSum / data.total) : 0,
    }))
    .sort((a, b) => b.overdueCount - a.overdueCount || b.kevCount - a.kevCount || b.totalFindings - a.totalFindings);

  const buildPivot = (
    keyFn: (f: CorrelatedFinding) => { key: string; label: string }
  ): ExecutivePivotRow[] => {
    const map = new Map<
      string,
      {
        label: string;
        total: number;
        crit: number;
        high: number;
        medLow: number;
        kev: number;
        overdue: number;
        quickFix: number;
        ageSum: number;
      }
    >();
    for (const f of sortedFindings) {
      const { key, label } = keyFn(f);
      const row = map.get(key) || {
        label,
        total: 0,
        crit: 0,
        high: 0,
        medLow: 0,
        kev: 0,
        overdue: 0,
        quickFix: 0,
        ageSum: 0,
      };
      row.total += 1;
      if (f.severity === 'CRITICAL') row.crit += 1;
      else if (f.severity === 'HIGH') row.high += 1;
      else row.medLow += 1;
      if (f.kevEntry) row.kev += 1;
      if (typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0) row.overdue += 1;
      if (f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild') row.quickFix += 1;
      row.ageSum += f.agingDays ?? 0;
      map.set(key, row);
    }
    return Array.from(map.entries())
      .map(([key, d]) => ({
        key,
        label: d.label,
        totalFindings: d.total,
        criticalCount: d.crit,
        highCount: d.high,
        mediumLowCount: d.medLow,
        kevCount: d.kev,
        overdueCount: d.overdue,
        quickFixCount: d.quickFix,
        avgAgingDays: d.total > 0 ? Math.round(d.ageSum / d.total) : 0,
      }))
      .sort((a, b) => b.criticalCount - a.criticalCount || b.kevCount - a.kevCount || b.totalFindings - a.totalFindings);
  };

  const repoBreakdown = buildPivot((f) => {
    const label = getFindingRepoSource(f);
    return { key: label, label };
  });
  const vulnerabilityTypeBreakdown = buildPivot((f) => {
    const label = getFindingVulnerabilityType(f);
    return { key: label, label };
  });
  const ecosystemBreakdown = buildPivot((f) => ({
    key: f.ecosystem,
    label: f.ecosystem,
  }));

  // Network audit attestation
  const auditEntries = getNetworkAuditLog();
  const totalOutboundBytesLogged = auditEntries.reduce((sum, e) => sum + (e.bytesSent ?? 0), 0);
  const blockedRequestsCount = auditEntries.filter((e) => e.status === 'BLOCKED_AIRGAP').length;
  const allowedRequestsCount = auditEntries.filter(
    (e) => e.status === 'ALLOWED_OSV' || e.status === 'ALLOWED_INTEL'
  ).length;

  return {
    schemaVersion: '1.1.0',
    reportTitle: 'VulnLens Executive Vulnerability Intelligence Security Report',
    generatedAt,
    executionContext: {
      workspaceName: input.workspaceName || 'VulnLens Local Workspace',
      activeRole: input.userRole,
      networkMode: input.networkMode,
      intelligenceSource: input.intelligenceSource,
      alertCvssThreshold: input.alertCvssThreshold,
      techStackProfile: {
        id: input.activeProfile?.id || 'all',
        name: input.activeProfile?.name || 'All Ecosystems',
        ecosystems: input.activeProfile?.ecosystems || [],
      },
      radarLastSyncedAt: input.radarLastSyncedAt,
      feedStatuses: input.radarStatuses.map((s) => ({
        source: s.source,
        state: s.state,
        count: s.count,
        detail: s.detail,
      })),
    },
    executiveSummary: {
      postureScore: posture.score,
      riskGrade: posture.grade,
      riskRating: posture.rating,
      totalPackagesScanned: input.packages.length,
      runtimePackagesScanned: runtimePackages.length,
      runtimeCleanPosturePct,
      totalFindings: input.findings.length,
      thresholdBreaches,
      severityBreakdown,
      lifecycleBreakdown,
      cisaKevCount,
      ransomwareLinkedCount,
      slaOverdueCount,
      avgAgingDays,
      maxAgingDays,
      linkedSecureCodeGuides,
    },
    repoBreakdown,
    vulnerabilityTypeBreakdown,
    ecosystemBreakdown,
    teamBacklogSummary,
    effortBreakdown,
    owaspBreakdown,
    prioritizedRemediationQueue: sortedFindings.map((f, index) => {
      const note = input.triageNotes[f.id];
      const aivss = assessRepoFinding(f, agentic);
      return {
        rank: index + 1,
        cveId: f.cveId,
        advisoryId: f.advisoryId,
        packageName: f.packageName,
        ecosystem: f.ecosystem,
        repoSource: getFindingRepoSource(f),
        vulnerabilityType: getFindingVulnerabilityType(f),
        scope: f.scope,
        severity: f.severity,
        cvssScore: Number(f.cvssScore.toFixed(1)),
        aivssScore: aivss ? formatAivssScore(aivss, '-') : null,
        aivssEffectClass: aivss ? aivss.effectClass : null,
        epssScorePct:
          typeof f.epssScore === 'number' ? Number((f.epssScore * 100).toFixed(1)) : null,
        lifecycleState: f.lifecycleState,
        isCisaKev: Boolean(f.kevEntry),
        kevDueDate: f.kevEntry?.dueDate || null,
        ransomwareCampaignUse: f.kevEntry?.knownRansomwareCampaignUse || null,
        currentVersion: f.manifestVersion || f.vitVersion || f.artifactVersion || 'Detected',
        artifactVersion: f.artifactVersion || null,
        fixedVersion: f.fixedVersion || 'Verify patched release',
        fixEffort: f.fixEffort,
        firstFoundAt: f.firstFoundAt || null,
        agingDays: f.agingDays ?? 0,
        slaDueDate: f.slaDueDate || f.kevEntry?.dueDate || f.vitRecord?.dueDate || null,
        slaDaysRemaining: typeof f.slaDaysRemaining === 'number' ? f.slaDaysRemaining : null,
        owaspCategory: f.owaspCategory,
        owaspAsvs: f.owaspAsvs || 'ASVS 5.0 V15.1',
        cweIds: f.cweIds,
        serviceNowVit: f.vitRecord?.vitNumber || null,
        assignmentGroup: f.vitRecord?.assignmentGroup || null,
        triageStatus: note?.status || f.vitRecord?.state || 'OPEN',
        triageOwner: note?.owner || f.vitRecord?.assignmentGroup || null,
        triageNote: note?.note || null,
        summary: f.summary,
      };
    }),
    globalThreatRadarSnapshot: {
      totalAdvisoriesInProfile: sortedRadar.length,
      criticalInProfile: sortedRadar.filter((r) => r.severity === 'CRITICAL').length,
      kevInProfile: sortedRadar.filter((r) => Boolean(r.kevEntry)).length,
      advisories: sortedRadar.slice(0, 40).map((r) => ({
        cveId: r.cveId,
        advisoryId: r.advisoryId,
        source: r.source,
        ecosystem: r.ecosystem,
        packageName: r.packageName,
        severity: r.severity,
        cvssScore: Number(r.cvssScore.toFixed(1)),
        epssScorePct: Number((r.epssScore * 100).toFixed(1)),
        isCisaKev: Boolean(r.kevEntry),
        affectedRange: r.affectedRange,
        fixedVersion: r.fixedVersion || 'See advisory',
        publishedAt: r.publishedAt,
        summary: r.summary,
      })),
    },
    privacyAndAuditAttestation: {
      zeroBackendVerified: true,
      zeroCredentialsVerified: true,
      networkMode: input.networkMode,
      totalOutboundBytesLogged,
      allowedRequestsCount,
      blockedRequestsCount,
      statement:
        input.networkMode === 'AIR_GAPPED'
          ? 'Generated 100% locally in Air-Gapped Mode. Zero external network traffic was permitted during analysis and report creation.'
          : 'Generated 100% locally in the browser. Live mode queried only public OSV/NVD/CISA endpoints using package coordinates; zero source code, manifests, or ServiceNow dumps were uploaded.',
    },
  };
}

export function exportExecutiveReportJson(input: ExecutiveReportInput): void {
  const report = buildExecutiveSecurityReport(input);
  const dateStamp = report.generatedAt.slice(0, 10);
  const blob = new Blob([JSON.stringify(report, null, 2)], {
    type: 'application/json;charset=utf-8',
  });
  triggerBlobDownload(blob, `vulnlens-executive-report-${dateStamp}.json`);
}

function getGradeColor(grade: 'A' | 'B' | 'C' | 'D' | 'F'): [number, number, number] {
  switch (grade) {
    case 'A':
      return [16, 185, 129]; // emerald
    case 'B':
      return [37, 99, 235]; // blue
    case 'C':
      return [217, 119, 6]; // amber
    case 'D':
      return [234, 88, 12]; // orange
    case 'F':
      return [225, 29, 72]; // rose
  }
}

export async function exportExecutiveReportPdf(input: ExecutiveReportInput): Promise<void> {
  const report = buildExecutiveSecurityReport(input);
  const [{ jsPDF }, autoTableModule] = await Promise.all([
    import('jspdf'),
    import('jspdf-autotable'),
  ]);
  const autoTable = autoTableModule.default;

  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'pt',
    format: 'a4',
    compress: true,
  });

  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 36;
  const contentWidth = pageWidth - margin * 2;
  const dateStamp = report.generatedAt.slice(0, 10);

  // --- Executive Cover Banner ---
  doc.setFillColor(15, 23, 42); // slate-900
  doc.rect(0, 0, pageWidth, 94, 'F');
  doc.setFillColor(37, 99, 235); // blue-600 accent bar
  doc.rect(0, 94, pageWidth, 4, 'F');

  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(17);
  doc.text('VulnLens Executive Security Report', margin, 36);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.setTextColor(203, 213, 225);
  doc.text(
    'Vulnerability Intelligence, ServiceNow VIT Reconciliation & Remediation Posture',
    margin,
    53
  );

  const modeLabel =
    report.executionContext.networkMode === 'AIR_GAPPED'
      ? 'AIR-GAPPED (OFFLINE)'
      : `LIVE INTEL (${report.executionContext.intelligenceSource})`;
  doc.setFontSize(8.5);
  doc.setTextColor(148, 163, 184);
  doc.text(
    cleanText(
      `Generated: ${report.generatedAt.replace('T', ' ').slice(0, 19)} UTC  |  Mode: ${modeLabel}  |  View: ${ROLE_LABELS[report.executionContext.activeRole]}  |  Profile: ${report.executionContext.techStackProfile.name}`,
      140
    ),
    margin,
    74
  );

  // Grade badge on right side of banner
  const [grR, grG, grB] = getGradeColor(report.executiveSummary.riskGrade);
  const badgeW = 92;
  const badgeH = 54;
  const badgeX = pageWidth - margin - badgeW;
  const badgeY = 20;
  doc.setFillColor(grR, grG, grB);
  doc.roundedRect(badgeX, badgeY, badgeW, badgeH, 6, 6, 'F');
  doc.setTextColor(255, 255, 255);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text(report.executiveSummary.riskGrade, badgeX + 18, badgeY + 34);
  doc.setFontSize(8);
  doc.text('POSTURE', badgeX + 44, badgeY + 21);
  doc.setFontSize(11);
  doc.text(`${report.executiveSummary.postureScore}/100`, badgeX + 44, badgeY + 35);
  doc.setFontSize(7.5);
  doc.text(report.executiveSummary.riskRating, badgeX + 12, badgeY + 47);

  let y = 116;

  // --- Section 1: Executive Risk Summary KPI Cards ---
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('1. Executive Risk Posture & KPI Summary', margin, y);
  y += 12;

  const summary = report.executiveSummary;
  const kpiCards = [
    {
      label: 'Total Findings',
      value: String(summary.totalFindings),
      sub: `${summary.totalPackagesScanned} packages scanned`,
      accent: [37, 99, 235] as [number, number, number],
    },
    {
      label: 'Critical / High',
      value: `${summary.severityBreakdown.CRITICAL} / ${summary.severityBreakdown.HIGH}`,
      sub: `Alert threshold CVSS >= ${report.executionContext.alertCvssThreshold.toFixed(1)}`,
      accent: [225, 29, 72] as [number, number, number],
    },
    {
      label: 'CISA KEV Exploits',
      value: String(summary.cisaKevCount),
      sub: `${summary.ransomwareLinkedCount} known ransomware linked`,
      accent: [220, 38, 38] as [number, number, number],
    },
    {
      label: 'Threshold Breaches',
      value: String(summary.thresholdBreaches),
      sub: `CVSS >= ${report.executionContext.alertCvssThreshold.toFixed(1)} or KEV`,
      accent: [217, 119, 6] as [number, number, number],
    },
    {
      label: 'SLA Overdue / Avg Age',
      value: `${summary.slaOverdueCount} / ${summary.avgAgingDays}d`,
      sub: `Oldest finding: ${summary.maxAgingDays} days`,
      accent: [124, 58, 237] as [number, number, number],
    },
    {
      label: 'Runtime Clean Posture',
      value: `${summary.runtimeCleanPosturePct}%`,
      sub: `${summary.linkedSecureCodeGuides} OWASP fix guides mapped`,
      accent: [16, 185, 129] as [number, number, number],
    },
  ];

  const cardCols = 3;
  const cardGap = 10;
  const cardW = (contentWidth - cardGap * (cardCols - 1)) / cardCols;
  const cardH = 54;

  kpiCards.forEach((card, idx) => {
    const col = idx % cardCols;
    const row = Math.floor(idx / cardCols);
    const cx = margin + col * (cardW + cardGap);
    const cy = y + row * (cardH + 8);

    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(cx, cy, cardW, cardH, 4, 4, 'FD');

    doc.setFillColor(card.accent[0], card.accent[1], card.accent[2]);
    doc.rect(cx, cy + 6, 3, cardH - 12, 'F');

    doc.setTextColor(100, 116, 139);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.5);
    doc.text(card.label.toUpperCase(), cx + 10, cy + 15);

    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(14);
    doc.text(card.value, cx + 10, cy + 33);

    doc.setTextColor(100, 116, 139);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.text(cleanText(card.sub, 38), cx + 10, cy + 45);
  });

  y += cardH * 2 + 24;

  // --- Lifecycle & Classification Breakdown Table ---
  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'grid',
    headStyles: {
      fillColor: [30, 41, 59],
      textColor: 255,
      fontSize: 8.5,
      fontStyle: 'bold',
    },
    bodyStyles: { fontSize: 8.5, textColor: [30, 41, 59] },
    head: [['Classification / Signal', 'Count', 'Executive Meaning']],
    body: [
      [
        'Predicted Early (Pre-VIT)',
        String(summary.lifecycleBreakdown.PREDICTED_EARLY),
        'Detected locally from manifests before ServiceNow VIT creation - fix proactively.',
      ],
      [
        'Active ServiceNow VIT',
        String(summary.lifecycleBreakdown.ACTIVE_VIT),
        'Confirmed in both codebase manifest and enterprise ServiceNow VIT inventory.',
      ],
      [
        'Build Drift (Stale Artifact)',
        String(summary.lifecycleBreakdown.BUILD_DRIFT),
        'Patched in Git manifest, but stale vulnerable artifact remains deployed - trigger CI rebuild.',
      ],
      [
        'Base Image Risk (Dockerfile)',
        String(summary.lifecycleBreakdown.BASE_IMAGE_RISK),
        'EOL, deprecated, or unpinned container base image detected in Dockerfile.',
      ],
    ],
    columnStyles: {
      0: { cellWidth: 145, fontStyle: 'bold' },
      1: { cellWidth: 46, halign: 'center', fontStyle: 'bold' },
    },
  });

  y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 110;
  y += 18;

  // --- Repository & Vulnerability Type Pivot Breakdown (for Managers) ---
  if (report.repoBreakdown.length > 0) {
    if (y > pageHeight - 150) {
      doc.addPage();
      y = margin;
    }
    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.text('Repository / Manifest Exposure Pivot', margin, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.8 },
      bodyStyles: { fontSize: 7.6, textColor: [30, 41, 59] },
      head: [['Repository / Source Manifest', 'Total', 'Crit', 'High', 'Med/Low', 'KEV', 'Overdue', 'Avg Age']],
      body: report.repoBreakdown.map((r) => [
        cleanText(r.label, 42),
        String(r.totalFindings),
        String(r.criticalCount),
        String(r.highCount),
        String(r.mediumLowCount),
        String(r.kevCount),
        String(r.overdueCount),
        `${r.avgAgingDays}d`,
      ]),
      columnStyles: {
        1: { halign: 'center', cellWidth: 38 },
        2: { halign: 'center', cellWidth: 36, fontStyle: 'bold' },
        3: { halign: 'center', cellWidth: 36 },
        4: { halign: 'center', cellWidth: 46 },
        5: { halign: 'center', cellWidth: 36 },
        6: { halign: 'center', cellWidth: 46 },
        7: { halign: 'center', cellWidth: 44 },
      },
    });
    y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 90;
    y += 16;
  }

  if (report.vulnerabilityTypeBreakdown.length > 0) {
    if (y > pageHeight - 150) {
      doc.addPage();
      y = margin;
    }
    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.text('Vulnerability Classification Pivot (by Type)', margin, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.8 },
      bodyStyles: { fontSize: 7.6, textColor: [30, 41, 59] },
      head: [['Vulnerability Type / Class', 'Total', 'Crit', 'High', 'Med/Low', 'KEV', 'Quick Fixes', 'Avg Age']],
      body: report.vulnerabilityTypeBreakdown.map((t) => [
        cleanText(t.label, 42),
        String(t.totalFindings),
        String(t.criticalCount),
        String(t.highCount),
        String(t.mediumLowCount),
        String(t.kevCount),
        String(t.quickFixCount),
        `${t.avgAgingDays}d`,
      ]),
      columnStyles: {
        1: { halign: 'center', cellWidth: 38 },
        2: { halign: 'center', cellWidth: 36, fontStyle: 'bold' },
        3: { halign: 'center', cellWidth: 36 },
        4: { halign: 'center', cellWidth: 46 },
        5: { halign: 'center', cellWidth: 36 },
        6: { halign: 'center', cellWidth: 52 },
        7: { halign: 'center', cellWidth: 44 },
      },
    });
    y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 90;
    y += 16;
  }

  // --- Team Ownership & SLA Rollup (for Engineering Managers & Leadership) ---
  if (report.teamBacklogSummary.length > 0) {
    if (y > pageHeight - 140) {
      doc.addPage();
      y = margin;
    }
    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(10.5);
    doc.text('Engineering Team Ownership, SLA Exposure & Effort Mix', margin, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 8 },
      bodyStyles: { fontSize: 7.8, textColor: [30, 41, 59] },
      head: [['Assignment Group / Team', 'Total', 'Crit / High', 'CISA KEV', 'SLA Overdue', 'Quick Fixes', 'Avg Age']],
      body: report.teamBacklogSummary.map((t) => [
        cleanText(t.assignmentGroup, 38),
        String(t.totalFindings),
        String(t.criticalOrHighCount),
        String(t.kevCount),
        String(t.overdueCount),
        String(t.quickFixCount),
        `${t.avgAgingDays}d`,
      ]),
      columnStyles: {
        1: { halign: 'center', cellWidth: 42 },
        2: { halign: 'center', cellWidth: 52 },
        3: { halign: 'center', cellWidth: 48 },
        4: { halign: 'center', cellWidth: 58 },
        5: { halign: 'center', cellWidth: 54 },
        6: { halign: 'center', cellWidth: 46 },
      },
    });
    y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 90;
    y += 18;
  }

  // --- Section 2: Prioritized Remediation Queue ---
  if (y > pageHeight - 160) {
    doc.addPage();
    y = margin;
  }

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('2. Prioritized Remediation Action Queue', margin, y);
  y += 10;

  if (report.prioritizedRemediationQueue.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text(
      'No repository manifest findings loaded yet. Ingest manifests or load the sample enterprise workspace to populate remediation items.',
      margin,
      y + 12,
      { maxWidth: contentWidth }
    );
    y += 34;
  } else {
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'striped',
      headStyles: {
        fillColor: [15, 23, 42],
        textColor: 255,
        fontSize: 7.5,
        fontStyle: 'bold',
      },
      bodyStyles: { fontSize: 7.2, textColor: [30, 41, 59], cellPadding: 4 },
      head: [
        [
          '#',
          'CVE / Advisory',
          'Package (Ecosystem)',
          report.prioritizedRemediationQueue.some((row) => row.aivssScore) ? 'Sev / CVSS / AIVSS' : 'Sev / CVSS',
          'KEV / Age',
          'Lifecycle',
          'Current -> Fixed',
          'Owner / VIT',
        ],
      ],
      body: report.prioritizedRemediationQueue.slice(0, 60).map((row) => [
        String(row.rank),
        cleanText(row.cveId, 24),
        cleanText(`${row.packageName} (${row.ecosystem})`, 36),
        `${row.severity} (${row.cvssScore.toFixed(1)})${row.aivssScore ? `\nAIVSS ${row.aivssScore} ${row.aivssEffectClass}` : ''}`,
        row.isCisaKev
          ? `KEV (${row.kevDueDate || 'Due'})`
          : `${row.agingDays}d${row.slaDueDate ? ` | ${row.slaDueDate}` : ''}`,
        cleanText(row.lifecycleState, 18),
        cleanText(`${row.currentVersion} -> ${row.fixedVersion}`, 30),
        cleanText(
          row.serviceNowVit
            ? `${row.serviceNowVit} (${row.triageStatus})`
            : row.triageOwner || row.triageStatus,
          28
        ),
      ]),
      columnStyles: {
        0: { cellWidth: 20, halign: 'center' },
        1: { cellWidth: 74, fontStyle: 'bold' },
        2: { cellWidth: 96 },
        3: { cellWidth: 62, fontStyle: 'bold' },
        4: { cellWidth: 66 },
        5: { cellWidth: 64 },
        6: { cellWidth: 76 },
        7: { cellWidth: 65 },
      },
      didParseCell: (hookData) => {
        if (hookData.section === 'body' && hookData.column.index === 3) {
          const text = String(hookData.cell.raw || '');
          if (text.startsWith('CRITICAL')) {
            hookData.cell.styles.textColor = [190, 18, 60];
          } else if (text.startsWith('HIGH')) {
            hookData.cell.styles.textColor = [194, 65, 12];
          }
        }
        if (hookData.section === 'body' && hookData.column.index === 4) {
          const text = String(hookData.cell.raw || '');
          if (text.startsWith('KEV')) {
            hookData.cell.styles.textColor = [190, 18, 60];
            hookData.cell.styles.fontStyle = 'bold';
          }
        }
      },
    });
    y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 120;
    y += 20;
  }

  // --- Section 3: OWASP Top 10:2025 & ASVS 5.0 Posture ---
  if (report.owaspBreakdown.length > 0) {
    if (y > pageHeight - 150) {
      doc.addPage();
      y = margin;
    }
    doc.setTextColor(15, 23, 42);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.text('3. OWASP Top 10:2025 & ASVS 5.0 Coverage', margin, y);
    y += 10;

    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 8 },
      bodyStyles: { fontSize: 7.8, textColor: [30, 41, 59] },
      head: [['OWASP Category', 'Control / ASVS', 'Findings', 'Crit/High', 'KEV', 'Affected Components']],
      body: report.owaspBreakdown.map((row) => [
        cleanText(`${row.owaspCategory} - ${row.owaspName}`, 42),
        cleanText(row.owaspAsvs, 22),
        String(row.findingCount),
        String(row.criticalOrHighCount),
        String(row.kevCount),
        cleanText(row.samplePackages.join(', '), 44),
      ]),
      columnStyles: {
        2: { halign: 'center', cellWidth: 46 },
        3: { halign: 'center', cellWidth: 48 },
        4: { halign: 'center', cellWidth: 36 },
      },
    });

    y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 90;
    y += 20;
  }

  // --- Section 4: Global Threat Radar Snapshot ---
  if (y > pageHeight - 160) {
    doc.addPage();
    y = margin;
  }

  const radarSectionNum = report.owaspBreakdown.length > 0 ? '4' : '3';
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text(
    `${radarSectionNum}. Global Threat Radar Snapshot (${cleanText(report.executionContext.techStackProfile.name, 42)})`,
    margin,
    y
  );
  y += 10;

  if (report.globalThreatRadarSnapshot.advisories.length === 0) {
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text('No radar advisories matched the currently selected Tech Stack Profile.', margin, y + 12);
    y += 30;
  } else {
    autoTable(doc, {
      startY: y,
      margin: { left: margin, right: margin },
      theme: 'striped',
      headStyles: { fillColor: [30, 41, 59], textColor: 255, fontSize: 7.5 },
      bodyStyles: { fontSize: 7.2, textColor: [30, 41, 59], cellPadding: 4 },
      head: [['CVE / ID', 'Source', 'Ecosystem / Package', 'Sev / CVSS', 'KEV', 'Fixed', 'Summary']],
      body: report.globalThreatRadarSnapshot.advisories.slice(0, 20).map((r) => [
        cleanText(r.cveId, 22),
        cleanText(r.source, 12),
        cleanText(`${r.ecosystem}: ${r.packageName}`, 34),
        `${r.severity} (${r.cvssScore.toFixed(1)})`,
        r.isCisaKev ? 'YES' : 'No',
        cleanText(r.fixedVersion, 16),
        cleanText(r.summary, 68),
      ]),
      columnStyles: {
        0: { cellWidth: 72, fontStyle: 'bold' },
        1: { cellWidth: 44 },
        2: { cellWidth: 96 },
        3: { cellWidth: 60 },
        4: { cellWidth: 28, halign: 'center' },
        5: { cellWidth: 52 },
      },
    });
    y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? y + 100;
    y += 18;
  }

  // --- Privacy & Zero-Exfiltration Attestation Box ---
  if (y > pageHeight - 95) {
    doc.addPage();
    y = margin;
  }
  const att = report.privacyAndAuditAttestation;
  doc.setFillColor(240, 253, 244); // emerald-50
  doc.setDrawColor(167, 243, 208); // emerald-200
  doc.roundedRect(margin, y, contentWidth, 62, 5, 5, 'FD');

  doc.setTextColor(6, 95, 70);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text('Local-First Privacy & Zero-Exfiltration Attestation', margin + 12, y + 16);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(20, 83, 45);
  doc.text(cleanText(att.statement, 240), margin + 12, y + 30, {
    maxWidth: contentWidth - 24,
  });
  doc.text(
    `Session Network Audit: ${att.allowedRequestsCount} allowlisted public intel requests | ${att.blockedRequestsCount} blocked requests | ${att.totalOutboundBytesLogged} bytes sent (coordinates only).`,
    margin + 12,
    y + 52
  );

  // --- Consistent Page Footers ---
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(226, 232, 240);
    doc.line(margin, pageHeight - 28, pageWidth - margin, pageHeight - 28);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      'VulnLens Executive Vulnerability Intelligence Report  |  100% Browser-Local & Zero-Backend',
      margin,
      pageHeight - 16
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - margin, pageHeight - 16, {
      align: 'right',
    });
  }

  doc.save(`vulnlens-executive-report-${dateStamp}.pdf`);
}
