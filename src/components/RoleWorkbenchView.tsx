import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  BarChart3,
  Briefcase,
  Code2,
  Layers,
  Loader2,
  Package,
  Play,
  Radar,
  RefreshCw,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { AgenticProfilePanel } from '@/src/components/workbench/AgenticProfilePanel';
import { AlertSummaryBar } from '@/src/components/workbench/AlertSummaryBar';
import { FixPlanPanel } from '@/src/components/workbench/FixPlanPanel';
import {
  ManagerMetricsPanel,
  type ManagerPivotFilter,
} from '@/src/components/workbench/ManagerMetricsPanel';
import { PersonaInsightsPanel } from '@/src/components/workbench/PersonaInsightsPanel';
import { RepoFindingsTable } from '@/src/components/workbench/RepoFindingsTable';
import { WorkbenchExportMenu } from '@/src/components/workbench/WorkbenchExportMenu';
import type { ActiveScreen } from '@/src/hooks/useVulnLensWorkspace';
import {
  buildExecutiveSecurityReport,
  exportExecutiveReportJson,
  exportExecutiveReportPdf,
  getFindingRepoSource,
  getFindingVulnerabilityType,
} from '@/src/lib/executive-report';
import { isRaisedByAgenticContext, resolveAgenticProfile } from '@/src/lib/aivss';
import type { SourceFetchStatus } from '@/src/lib/threat-radar';
import { cn } from '@/src/lib/utils';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  RadarVulnerability,
  ServiceNowVitRecord,
  TechStackProfile,
  PolicyConfig,
  TriageNote,
  UserRole,
} from '@/src/types/vulnlens';

interface RoleWorkbenchViewProps {
  readonly userRole: UserRole;
  readonly packages: ParsedPackage[];
  readonly vitRecords: ServiceNowVitRecord[];
  readonly findings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly scanHistory?: readonly import('@/src/lib/scan-history').ScanHistoryEntry[];
  readonly isScanning: boolean;
  readonly scanStatusText: string;
  readonly radarItems: RadarVulnerability[];
  readonly intelligenceSource: IntelligenceSource;
  readonly networkMode: NetworkMode;
  readonly profiles: TechStackProfile[];
  readonly activeProfileId: string;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly alertCvssThreshold: number;
  readonly policyConfig: PolicyConfig;
  readonly onUpdatePolicyConfig: (policy: PolicyConfig) => void;
  readonly agenticProfile: AgenticProfileSetting | null;
  readonly onChangeAgenticProfile: (profile: AgenticProfileSetting | null) => void;
  readonly onBulkSaveTriageNotes: (notes: readonly TriageNote[]) => void;
  readonly browserNotificationsEnabled: boolean;
  readonly onChangeAlertCvssThreshold: (threshold: number) => void;
  readonly onToggleBrowserNotifications: () => void;
  readonly onSelectDetail: (item: CorrelatedFinding | RadarVulnerability) => void;
  readonly onOpenComparatorRule: (ruleId: string) => void;
  readonly onLoadSampleSandbox: () => void;
  readonly onGoToUpload: () => void;
  readonly onNavigateScreen: (screen: ActiveScreen) => void;
}

const ROLE_META: Readonly<
  Record<
    UserRole,
    {
      readonly label: string;
      readonly subtitle: string;
      readonly icon: React.ComponentType<{ className?: string }>;
    }
  >
> = {
  dev: {
    label: 'Developer Repo Queue',
    subtitle:
      'Focused on exact package upgrades, build-drift rebuilds, and copy-ready secure code patches.',
    icon: Code2,
  },
  architect: {
    label: 'Architect Repo Queue',
    subtitle:
      'Focused on container base images, OWASP Top 10 / ASVS 4.0 posture, build drift, and stack risk.',
    icon: Layers,
  },
  po: {
    label: 'Product Owner Repo Queue',
    subtitle:
      'Focused on release blockers (Critical & CISA KEV), ServiceNow SLA due dates, and team ownership.',
    icon: Briefcase,
  },
  manager: {
    label: 'Engineering Manager Repo Queue',
    subtitle:
      'Executive metrics, team SLA exposure, remediation effort mix, backlog aging, and board-ready reporting.',
    icon: BarChart3,
  },
  seceng: {
    label: 'Security Engineer Repo Queue',
    subtitle:
      'Full SOC & AppSec posture with CVSS/EPSS exploitability, CISA KEV directives, and ServiceNow VITs.',
    icon: ShieldCheck,
  },
};

export function RoleWorkbenchView({
  userRole,
  packages,
  vitRecords,
  findings,
  triageNotes,
  scanHistory = [],
  isScanning,
  scanStatusText,
  radarItems,
  intelligenceSource,
  networkMode,
  profiles,
  activeProfileId,
  radarLastSyncedAt,
  radarStatuses,
  alertCvssThreshold,
  policyConfig,
  onUpdatePolicyConfig,
  agenticProfile,
  onChangeAgenticProfile,
  onBulkSaveTriageNotes,
  browserNotificationsEnabled,
  onChangeAlertCvssThreshold,
  onToggleBrowserNotifications,
  onSelectDetail,
  onOpenComparatorRule,
  onLoadSampleSandbox,
  onGoToUpload,
  onNavigateScreen,
}: RoleWorkbenchViewProps) {
  const [repoSearch, setRepoSearch] = useState('');
  const [repoView, setRepoView] = useState<'findings' | 'fixplan'>('findings');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [lifecycleFilter, setLifecycleFilter] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [agenticOnly, setAgenticOnly] = useState(false);
  const [quickFilter, setQuickFilter] = useState<
    | 'NONE'
    | 'CODE_GUIDES'
    | 'BLOCKERS'
    | 'HAS_DUE_DATE'
    | 'VIT_OR_DRIFT'
    | 'OVERDUE'
    | 'QUICK_WINS'
    | 'UNTRIAGED'
  >('NONE');
  const [includeDevDeps, setIncludeDevDeps] = useState(userRole !== 'po');
  const [ciFilter, setCiFilter] = useState('ALL');
  const [groupFilter, setGroupFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [owaspFilter, setOwaspFilter] = useState('ALL');
  const [pivotFilter, setPivotFilter] = useState<ManagerPivotFilter | null>(null);

  const resetRepoFilters = useCallback(() => {
    setRepoSearch('');
    setSeverityFilter('ALL');
    setLifecycleFilter('ALL');
    setKevOnly(false);
    setAgenticOnly(false);
    setQuickFilter('NONE');
    setCiFilter('ALL');
    setGroupFilter('ALL');
    setStateFilter('ALL');
    setOwaspFilter('ALL');
    setPivotFilter(null);
  }, []);

  // Reset stale filters whenever the user switches role profile
  useEffect(() => {
    setIncludeDevDeps(userRole !== 'po');
    resetRepoFilters();
  }, [userRole, resetRepoFilters]);

  const roleMeta = ROLE_META[userRole];
  const RoleIcon = roleMeta.icon;

  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) || profiles[0],
    [profiles, activeProfileId]
  );

  const uniqueCis = useMemo(
    () => Array.from(new Set(vitRecords.map((v) => v.configurationItem).filter(Boolean))).sort(),
    [vitRecords]
  );
  const uniqueGroups = useMemo(
    () => Array.from(new Set(vitRecords.map((v) => v.assignmentGroup).filter(Boolean))).sort(),
    [vitRecords]
  );
  const uniqueStates = useMemo(
    () => Array.from(new Set(vitRecords.map((v) => v.state).filter(Boolean))).sort(),
    [vitRecords]
  );
  const uniqueOwasp = useMemo(
    () => Array.from(new Set(findings.map((f) => f.owaspCategory).filter(Boolean))).sort(),
    [findings]
  );

  const agentic = useMemo(() => resolveAgenticProfile(agenticProfile), [agenticProfile]);

  const filteredFindings = useMemo(() => {
    const q = repoSearch.trim().toLowerCase();
    return findings.filter((f) => {
      if (agenticOnly && agentic && !isRaisedByAgenticContext(f, agentic)) return false;
      if (!includeDevDeps && f.scope === 'dev') return false;
      if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
      if (lifecycleFilter !== 'ALL' && f.lifecycleState !== lifecycleFilter) return false;
      if (kevOnly && !f.kevEntry) return false;
      if (quickFilter === 'CODE_GUIDES' && !f.matchedRuleId) return false;
      if (quickFilter === 'BLOCKERS' && f.severity !== 'CRITICAL' && !f.kevEntry) return false;
      if (
        quickFilter === 'HAS_DUE_DATE' &&
        !f.kevEntry?.dueDate &&
        !f.vitRecord?.dueDate &&
        !f.slaDueDate
      ) {
        return false;
      }
      if (
        quickFilter === 'VIT_OR_DRIFT' &&
        f.lifecycleState !== 'ACTIVE_VIT' &&
        f.lifecycleState !== 'BUILD_DRIFT'
      ) {
        return false;
      }
      if (
        quickFilter === 'OVERDUE' &&
        !(typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0)
      ) {
        return false;
      }
      if (
        quickFilter === 'QUICK_WINS' &&
        f.fixEffort !== 'Quick Patch' &&
        f.fixEffort !== 'CI Rebuild'
      ) {
        return false;
      }
      if (quickFilter === 'UNTRIAGED') {
        const st = triageNotes[f.id]?.status;
        if (st && st !== 'OPEN') return false;
      }
      if (ciFilter !== 'ALL' && f.vitRecord?.configurationItem !== ciFilter) return false;
      if (groupFilter !== 'ALL' && f.vitRecord?.assignmentGroup !== groupFilter) return false;
      if (stateFilter !== 'ALL' && f.vitRecord?.state !== stateFilter) return false;
      if (owaspFilter !== 'ALL' && f.owaspCategory !== owaspFilter) return false;
      if (pivotFilter) {
        if (pivotFilter.dimension === 'repo' && getFindingRepoSource(f) !== pivotFilter.value) {
          return false;
        }
        if (
          pivotFilter.dimension === 'type' &&
          getFindingVulnerabilityType(f) !== pivotFilter.value
        ) {
          return false;
        }
        if (pivotFilter.dimension === 'team') {
          const teamName =
            triageNotes[f.id]?.owner || f.vitRecord?.assignmentGroup || 'Unassigned / Pre-VIT';
          if (teamName !== pivotFilter.value) return false;
        }
        if (pivotFilter.dimension === 'ecosystem' && f.ecosystem !== pivotFilter.value) {
          return false;
        }
      }
      if (!q) return true;
      return [
        f.cveId,
        f.advisoryId,
        f.packageName,
        f.title,
        f.ecosystem,
        f.owaspCategory,
        getFindingRepoSource(f),
        getFindingVulnerabilityType(f),
        f.vitRecord?.vitNumber || '',
        f.vitRecord?.configurationItem || '',
        f.vitRecord?.assignmentGroup || '',
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [
    findings,
    includeDevDeps,
    severityFilter,
    lifecycleFilter,
    kevOnly,
    agenticOnly,
    agentic,
    quickFilter,
    ciFilter,
    groupFilter,
    stateFilter,
    owaspFilter,
    pivotFilter,
    triageNotes,
    repoSearch,
  ]);

  const kpiStats = useMemo(() => {
    const scopedFindings = includeDevDeps
      ? findings
      : findings.filter((f) => f.scope === 'runtime');
    const runtimeFindings = findings.filter((f) => f.scope === 'runtime');
    const runtimePackages = packages.filter((p) => p.scope === 'runtime');
    const vulnerableRuntimeNames = new Set(runtimeFindings.map((f) => f.packageName));
    const cleanPosturePct =
      runtimePackages.length > 0
        ? Math.max(
            0,
            Math.round(
              ((runtimePackages.length - vulnerableRuntimeNames.size) / runtimePackages.length) *
                100
            )
          )
        : 100;
    const dueDates = scopedFindings
      .map((f) => f.kevEntry?.dueDate || f.vitRecord?.dueDate || f.slaDueDate)
      .filter((d): d is string => Boolean(d))
      .sort();

    const overdueCount = scopedFindings.filter(
      (f) => typeof f.slaDaysRemaining === 'number' && f.slaDaysRemaining < 0
    ).length;
    const slaOnTrackPct =
      scopedFindings.length > 0
        ? Math.max(
            0,
            Math.round(((scopedFindings.length - overdueCount) / scopedFindings.length) * 100)
          )
        : 100;
    const quickWinsCount = scopedFindings.filter(
      (f) => f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild'
    ).length;
    const majorUpgradeCount = scopedFindings.filter((f) => f.fixEffort === 'Major Upgrade').length;
    const avgAgingDays =
      scopedFindings.length > 0
        ? Math.round(
            scopedFindings.reduce((acc, f) => acc + (f.agingDays ?? 0), 0) / scopedFindings.length
          )
        : 0;
    const triagedCount = scopedFindings.filter((f) => {
      const st = triageNotes[f.id]?.status;
      return st && st !== 'OPEN';
    }).length;
    const triageProgressPct =
      scopedFindings.length > 0 ? Math.round((triagedCount / scopedFindings.length) * 100) : 100;

    const postureSummary = buildExecutiveSecurityReport({
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      findings: scopedFindings,
      radarItems,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
      agenticProfile,
    }).executiveSummary;

    return {
      totalFindings: scopedFindings.length,
      kevCount: scopedFindings.filter((f) => Boolean(f.kevEntry)).length,
      earlyCount: scopedFindings.filter((f) => f.lifecycleState === 'PREDICTED_EARLY').length,
      driftCount: scopedFindings.filter((f) => f.lifecycleState === 'BUILD_DRIFT').length,
      baseImageCount: scopedFindings.filter((f) => f.lifecycleState === 'BASE_IMAGE_RISK').length,
      activeVitCount: scopedFindings.filter((f) => f.lifecycleState === 'ACTIVE_VIT').length,
      codeGuideCount: scopedFindings.filter((f) => Boolean(f.matchedRuleId)).length,
      blockersCount: scopedFindings.filter(
        (f) => f.severity === 'CRITICAL' || Boolean(f.kevEntry)
      ).length,
      cleanPosturePct,
      nearestDueDate: dueDates[0] || 'None',
      owaspCategoryCount: uniqueOwasp.length,
      radarTotal: radarItems.length,
      radarKevCount: radarItems.filter((r) => Boolean(r.kevEntry)).length,
      overdueCount,
      slaOnTrackPct,
      quickWinsCount,
      majorUpgradeCount,
      avgAgingDays,
      triagedCount,
      triageProgressPct,
      postureScore: postureSummary.postureScore,
      riskGrade: postureSummary.riskGrade,
      riskRating: postureSummary.riskRating,
    };
  }, [
    findings,
    includeDevDeps,
    packages,
    uniqueOwasp.length,
    radarItems,
    triageNotes,
    userRole,
    networkMode,
    intelligenceSource,
    alertCvssThreshold,
    activeProfile,
    radarLastSyncedAt,
    radarStatuses,
  ]);

  const roleCards = useMemo(() => {
    if (userRole === 'dev') {
      return [
        {
          label: 'Package Patches Needed',
          value: String(kpiStats.totalFindings),
          sub: 'Direct manifest & lockfile upgrades',
          tone: 'text-foreground',
          active:
            lifecycleFilter === 'ALL' &&
            severityFilter === 'ALL' &&
            !kevOnly &&
            quickFilter === 'NONE',
          onClick: () => resetRepoFilters(),
        },
        {
          label: 'Predicted Early (Pre-VIT)',
          value: String(kpiStats.earlyCount),
          sub: 'Fix before ServiceNow ticket opens',
          tone: 'text-amber-700 dark:text-amber-400',
          active: lifecycleFilter === 'PREDICTED_EARLY',
          onClick: () => {
            resetRepoFilters();
            setLifecycleFilter('PREDICTED_EARLY');
          },
        },
        {
          label: 'Build Drift (Rebuild CI)',
          value: String(kpiStats.driftCount),
          sub: 'Patched in Git, stale in artifact',
          tone: 'text-violet-700 dark:text-violet-400',
          active: lifecycleFilter === 'BUILD_DRIFT',
          onClick: () => {
            resetRepoFilters();
            setLifecycleFilter('BUILD_DRIFT');
          },
        },
        {
          label: 'Secure Code Guides',
          value: String(kpiStats.codeGuideCount),
          sub: 'Linked OWASP before/after diffs',
          tone: 'text-blue-700 dark:text-blue-400',
          active: quickFilter === 'CODE_GUIDES',
          onClick: () => {
            resetRepoFilters();
            setQuickFilter('CODE_GUIDES');
          },
        },
      ];
    }
    if (userRole === 'architect') {
      return [
        {
          label: 'Container Base Image Risks',
          value: String(kpiStats.baseImageCount),
          sub: 'Dockerfile FROM & EOL runtime tags',
          tone: 'text-blue-700 dark:text-blue-400',
          active: lifecycleFilter === 'BASE_IMAGE_RISK',
          onClick: () => {
            resetRepoFilters();
            setLifecycleFilter('BASE_IMAGE_RISK');
          },
        },
        {
          label: 'OWASP Top 10 Categories',
          value: String(kpiStats.owaspCategoryCount),
          sub: 'Distinct architecture risk classes',
          tone: 'text-foreground',
          active: lifecycleFilter === 'ALL' && quickFilter === 'NONE' && !kevOnly,
          onClick: () => resetRepoFilters(),
        },
        {
          label: 'Build Drift Gaps',
          value: String(kpiStats.driftCount),
          sub: 'Git vs. deployed artifact mismatch',
          tone: 'text-violet-700 dark:text-violet-400',
          active: lifecycleFilter === 'BUILD_DRIFT',
          onClick: () => {
            resetRepoFilters();
            setLifecycleFilter('BUILD_DRIFT');
          },
        },
        {
          label: 'Open Global Threat Radar',
          value: String(kpiStats.radarTotal),
          sub: `View live alerts · ${activeProfile?.name || 'All'}`,
          tone: 'text-amber-700 dark:text-amber-400',
          active: false,
          onClick: () => onNavigateScreen('radar'),
        },
      ];
    }
    if (userRole === 'po') {
      return [
        {
          label: 'Release Blockers (Crit / KEV)',
          value: String(kpiStats.blockersCount),
          sub: 'Runtime items needing sprint priority',
          tone: 'text-rose-700 dark:text-rose-400',
          active: quickFilter === 'BLOCKERS',
          onClick: () => {
            resetRepoFilters();
            setQuickFilter('BLOCKERS');
          },
        },
        {
          label: 'Open ServiceNow Tickets',
          value: String(kpiStats.activeVitCount),
          sub: 'Tracked compliance & SLA items',
          tone: 'text-amber-700 dark:text-amber-400',
          active: lifecycleFilter === 'ACTIVE_VIT',
          onClick: () => {
            resetRepoFilters();
            setLifecycleFilter('ACTIVE_VIT');
          },
        },
        {
          label: 'Nearest SLA / KEV Due',
          value: kpiStats.nearestDueDate,
          sub: 'Earliest remediation deadline',
          tone: 'text-foreground',
          active: quickFilter === 'HAS_DUE_DATE',
          onClick: () => {
            resetRepoFilters();
            setQuickFilter('HAS_DUE_DATE');
          },
        },
        {
          label: 'Runtime Clean Posture',
          value: `${kpiStats.cleanPosturePct}%`,
          sub: 'Runtime dependencies without alerts',
          tone: 'text-emerald-700 dark:text-emerald-400',
          active:
            lifecycleFilter === 'ALL' &&
            severityFilter === 'ALL' &&
            !kevOnly &&
            quickFilter === 'NONE',
          onClick: () => resetRepoFilters(),
        },
      ];
    }
    if (userRole === 'manager') {
      return [
        {
          label: 'Security Posture & Grade',
          value: `${kpiStats.postureScore}/100 · ${kpiStats.riskGrade}`,
          sub: `${kpiStats.riskRating} risk · ${kpiStats.cleanPosturePct}% clean runtime`,
          tone:
            kpiStats.postureScore >= 78
              ? 'text-emerald-700 dark:text-emerald-400'
              : kpiStats.postureScore >= 55
              ? 'text-amber-700 dark:text-amber-400'
              : 'text-rose-700 dark:text-rose-400',
          active:
            lifecycleFilter === 'ALL' &&
            severityFilter === 'ALL' &&
            !kevOnly &&
            quickFilter === 'NONE',
          onClick: () => resetRepoFilters(),
        },
        {
          label: 'SLA On-Track / Overdue',
          value: `${kpiStats.slaOnTrackPct}% · ${kpiStats.overdueCount} late`,
          sub: `Avg backlog age ${kpiStats.avgAgingDays}d`,
          tone:
            kpiStats.overdueCount > 0
              ? 'text-rose-700 dark:text-rose-400'
              : 'text-emerald-700 dark:text-emerald-400',
          active: quickFilter === 'OVERDUE',
          onClick: () => {
            resetRepoFilters();
            setQuickFilter('OVERDUE');
          },
        },
        {
          label: 'Quick-Win Fixes Ready',
          value: String(kpiStats.quickWinsCount),
          sub: `Low-effort patches/rebuilds (${kpiStats.majorUpgradeCount} major)`,
          tone: 'text-blue-700 dark:text-blue-400',
          active: quickFilter === 'QUICK_WINS',
          onClick: () => {
            resetRepoFilters();
            setQuickFilter('QUICK_WINS');
          },
        },
        {
          label: 'Triage & Governance Rate',
          value: `${kpiStats.triageProgressPct}%`,
          sub: `${kpiStats.triagedCount} of ${kpiStats.totalFindings} assigned or resolved`,
          tone: 'text-foreground',
          active: quickFilter === 'UNTRIAGED',
          onClick: () => {
            resetRepoFilters();
            setQuickFilter('UNTRIAGED');
          },
        },
      ];
    }
    return [
      {
        label: 'Live Radar Alerts',
        value: String(kpiStats.radarTotal),
        sub: `${kpiStats.radarKevCount} CISA KEV · Open Threat Radar`,
        tone: 'text-blue-700 dark:text-blue-400',
        active: false,
        onClick: () => onNavigateScreen('radar'),
      },
      {
        label: 'Repo CISA KEV Exploits',
        value: String(kpiStats.kevCount),
        sub: 'Active exploitation in codebase',
        tone: 'text-rose-700 dark:text-rose-400',
        active: kevOnly,
        onClick: () => {
          resetRepoFilters();
          setKevOnly(true);
        },
      },
      {
        label: 'Predicted Early (Pre-VIT)',
        value: String(kpiStats.earlyCount),
        sub: 'Zero-day & OSV pre-scanner hits',
        tone: 'text-amber-700 dark:text-amber-400',
        active: lifecycleFilter === 'PREDICTED_EARLY',
        onClick: () => {
          resetRepoFilters();
          setLifecycleFilter('PREDICTED_EARLY');
        },
      },
      {
        label: 'Active VITs & Build Drift',
        value: `${kpiStats.activeVitCount} / ${kpiStats.driftCount}`,
        sub: 'ServiceNow vs. artifact reconciliation',
        tone: 'text-violet-700 dark:text-violet-400',
        active: quickFilter === 'VIT_OR_DRIFT',
        onClick: () => {
          resetRepoFilters();
          setQuickFilter('VIT_OR_DRIFT');
        },
      },
    ];
  }, [
    userRole,
    kpiStats,
    activeProfile?.name,
    lifecycleFilter,
    severityFilter,
    kevOnly,
    quickFilter,
    resetRepoFilters,
    onNavigateScreen,
  ]);

  const [isExportingPdf, setIsExportingPdf] = useState(false);

  const buildExecutiveInput = useCallback(
    () => ({
      workspaceName: 'VulnLens Security Workbench',
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      findings: filteredFindings.length > 0 ? filteredFindings : findings,
      radarItems,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
      agenticProfile,
    }),
    [
      userRole,
      networkMode,
      intelligenceSource,
      alertCvssThreshold,
      activeProfile,
      packages,
      filteredFindings,
      findings,
      radarItems,
      radarLastSyncedAt,
      radarStatuses,
      triageNotes,
      agenticProfile,
    ]
  );

  const handleExportExecutivePdf = useCallback(async () => {
    setIsExportingPdf(true);
    try {
      await exportExecutiveReportPdf(buildExecutiveInput());
    } finally {
      setIsExportingPdf(false);
    }
  }, [buildExecutiveInput]);

  const handleExportExecutiveJson = useCallback(() => {
    exportExecutiveReportJson(buildExecutiveInput());
  }, [buildExecutiveInput]);

  const hasActiveRepoFilters =
    repoSearch !== '' ||
    severityFilter !== 'ALL' ||
    lifecycleFilter !== 'ALL' ||
    kevOnly ||
    (agenticOnly && agentic !== null) ||
    quickFilter !== 'NONE' ||
    ciFilter !== 'ALL' ||
    groupFilter !== 'ALL' ||
    stateFilter !== 'ALL' ||
    owaspFilter !== 'ALL' ||
    pivotFilter !== null;

  return (
    <div className="space-y-5">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <RoleIcon className="h-5 w-5 text-primary shrink-0" />
            <h1 className="text-2xl font-semibold tracking-[-0.025em] text-foreground text-balance">
              {roleMeta.label}
            </h1>
            {isScanning && (
              <span
                role="status"
                aria-live="polite"
                className="inline-flex items-center gap-1.5 text-xs text-blue-700 dark:text-blue-400 ml-2"
              >
                <RefreshCw className="h-3 w-3 animate-spin" />
                <span>{scanStatusText || 'Scanning...'}</span>
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground">{roleMeta.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {findings.length === 0 && (
            <Button type="button" size="sm" disabled={isScanning} onClick={onLoadSampleSandbox}>
              {isScanning ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Play className="h-3.5 w-3.5" />
              )}
              <span>{isScanning ? 'Loading Sample Repo...' : 'Load Sample Enterprise Repo'}</span>
            </Button>
          )}
          {findings.length > 0 && userRole === 'dev' && (
            <>
              <Button
                type="button"
                variant={repoView === 'fixplan' ? 'secondary' : 'default'}
                size="sm"
                onClick={() => setRepoView('fixplan')}
              >
                <Wrench className="h-3.5 w-3.5" />
                <span>Fix Plan</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => onNavigateScreen('advisor')}
              >
                <Package className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                <span>Library Advisor</span>
              </Button>
            </>
          )}
          {findings.length > 0 && userRole === 'seceng' && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => onNavigateScreen('radar')}
            >
              <Radar className="h-3.5 w-3.5 text-amber-600 dark:text-amber-400" />
              <span>Threat Radar</span>
            </Button>
          )}

          <WorkbenchExportMenu
            userRole={userRole}
            findings={findings}
            filteredFindings={filteredFindings}
            packages={packages}
            triageNotes={triageNotes}
            agenticProfile={agenticProfile}
            isExportingPdf={isExportingPdf}
            onExportExecutivePdf={handleExportExecutivePdf}
            onExportExecutiveJson={handleExportExecutiveJson}
          />
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        {roleCards.map((card) => (
          <button
            key={card.label}
            type="button"
            aria-pressed={card.active}
            onClick={card.onClick}
            className={cn(
              'min-w-0 text-left rounded-xl border bg-card px-4 py-4 transition-all duration-150 hover:border-foreground/25 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
              card.active
                ? 'border-foreground/45 bg-card ring-1 ring-foreground/15'
                : 'border-border'
            )}
          >
            <div className="flex items-center justify-between gap-2">
              <span
                className="text-[11px] font-medium text-muted-foreground truncate"
                title={card.label}
              >
                {card.label}
              </span>
              {card.active && (
                <span className="h-1.5 w-1.5 rounded-full bg-blue-600 dark:bg-blue-400 shrink-0" />
              )}
            </div>
            <div
              className={cn(
                'mt-1.5 font-mono text-xl xl:text-2xl leading-tight tracking-tight font-semibold tabular-nums truncate',
                card.tone
              )}
              title={card.value}
            >
              {card.value}
            </div>
            <div className="mt-1 text-[11px] text-muted-foreground truncate" title={card.sub}>
              {card.sub}
            </div>
          </button>
        ))}
      </div>

      <PersonaInsightsPanel
        role={userRole}
        findings={findings}
        triageNotes={triageNotes}
        policyConfig={policyConfig}
        onUpdatePolicyConfig={onUpdatePolicyConfig}
        agenticProfile={agenticProfile}
        scanHistory={scanHistory}
        packageCount={packages.length}
        packages={packages}
        onSelectFinding={onSelectDetail}
        onFilterBySeverity={(sev) => {
          resetRepoFilters();
          if (sev === 'BLOCKERS') {
            setQuickFilter('BLOCKERS');
          } else {
            setSeverityFilter(sev);
          }
          setRepoView('findings');
        }}
        onFilterByEcosystem={(eco) => {
          resetRepoFilters();
          setPivotFilter({ dimension: 'ecosystem', value: eco });
          setRepoView('findings');
        }}
        onOpenFixPlan={() => setRepoView('fixplan')}
      />

      <AgenticProfilePanel
        packages={packages}
        agenticProfile={agenticProfile}
        onChangeAgenticProfile={onChangeAgenticProfile}
      />

      {userRole === 'manager' && (
        <ManagerMetricsPanel
          findings={findings}
          triageNotes={triageNotes}
          activePivotFilter={pivotFilter}
          onSelectPivotFilter={setPivotFilter}
          onLoadSampleSandbox={onLoadSampleSandbox}
          onGoToUpload={onGoToUpload}
        />
      )}

      {findings.length > 0 && (
        <AlertSummaryBar
          findings={findings}
          triageNotes={triageNotes}
          alertCvssThreshold={alertCvssThreshold}
          browserNotificationsEnabled={browserNotificationsEnabled}
          onChangeAlertCvssThreshold={onChangeAlertCvssThreshold}
          onToggleBrowserNotifications={onToggleBrowserNotifications}
        />
      )}

      {pivotFilter && (
        <div className="rounded-lg border border-blue-200 dark:border-blue-500/35 bg-blue-50/70 dark:bg-blue-950/25 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="text-foreground">
            <span className="text-muted-foreground">Active Pivot · </span>
            <span className="font-medium capitalize">
              {pivotFilter.dimension === 'repo'
                ? 'Repository / Source'
                : pivotFilter.dimension === 'type'
                ? 'Vulnerability Type'
                : pivotFilter.dimension === 'team'
                ? 'Team / Group'
                : 'Ecosystem'}
              :
            </span>{' '}
            <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">
              {pivotFilter.value}
            </span>{' '}
            <span className="text-muted-foreground font-mono tabular-nums">
              ({filteredFindings.length} finding{filteredFindings.length === 1 ? '' : 's'})
            </span>
          </div>
          <button
            type="button"
            onClick={() => setPivotFilter(null)}
            className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
          >
            Clear pivot
          </button>
        </div>
      )}

      <div
        role="group"
        aria-label="Repo queue view"
        className="inline-flex rounded-md border border-border bg-muted/40 p-0.5 text-xs"
      >
        {(
          [
            ['findings', `Findings (${findings.length})`],
            ['fixplan', 'Fix plan'],
          ] as const
        ).map(([view, label]) => (
          <button
            key={view}
            type="button"
            aria-pressed={repoView === view}
            onClick={() => setRepoView(view)}
            className={cn(
              'rounded px-3 py-1 font-medium cursor-pointer transition-colors',
              repoView === view ? 'bg-background text-foreground shadow-sm' : 'text-muted-foreground hover:text-foreground'
            )}
          >
            {label}
          </button>
        ))}
      </div>

      {repoView === 'fixplan' ? (
        <FixPlanPanel
          findings={findings}
          packages={packages}
          triageNotes={triageNotes}
          onSelectDetail={onSelectDetail}
        />
      ) : (
      <RepoFindingsTable
        userRole={userRole}
        findings={findings}
        filteredFindings={filteredFindings}
        triageNotes={triageNotes}
        agenticProfile={agenticProfile}
        isScanning={isScanning}
        repoSearch={repoSearch}
        severityFilter={severityFilter}
        lifecycleFilter={lifecycleFilter}
        kevOnly={kevOnly}
        agenticOnly={agenticOnly}
        includeDevDeps={includeDevDeps}
        ciFilter={ciFilter}
        groupFilter={groupFilter}
        stateFilter={stateFilter}
        owaspFilter={owaspFilter}
        uniqueCis={uniqueCis}
        uniqueGroups={uniqueGroups}
        uniqueStates={uniqueStates}
        uniqueOwasp={uniqueOwasp}
        hasActiveFilters={hasActiveRepoFilters}
        onChangeRepoSearch={setRepoSearch}
        onChangeSeverityFilter={(v) => {
          setQuickFilter('NONE');
          setSeverityFilter(v);
        }}
        onChangeLifecycleFilter={(v) => {
          setQuickFilter('NONE');
          setLifecycleFilter(v);
        }}
        onToggleAgenticOnly={() => setAgenticOnly((p) => !p)}
        onToggleKevOnly={() => {
          setQuickFilter('NONE');
          setKevOnly((p) => !p);
        }}
        onChangeIncludeDevDeps={setIncludeDevDeps}
        onChangeCiFilter={setCiFilter}
        onChangeGroupFilter={setGroupFilter}
        onChangeStateFilter={setStateFilter}
        onChangeOwaspFilter={setOwaspFilter}
        onResetFilters={resetRepoFilters}
        onSelectDetail={onSelectDetail}
        onOpenComparatorRule={onOpenComparatorRule}
        onLoadSampleSandbox={onLoadSampleSandbox}
        onGoToUpload={onGoToUpload}
        onBulkSaveTriageNotes={onBulkSaveTriageNotes}
      />
      )}
    </div>
  );
}
