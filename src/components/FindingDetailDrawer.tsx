import { useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Code2,
  ExternalLink,
  FileJson,
  FileText,
  Package,
  Save,
  ShieldAlert,
} from 'lucide-react';
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/src/components/ui/sheet';
import { Button } from '@/src/components/ui/button';
import { Input, Textarea } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import { CopyButton, ManifestUpgradeDiff, SideBySideCodeDiff } from '@/src/components/CodeDiffView';
import { FixSuggestion } from '@/src/components/workbench/FixSuggestion';
import {
  buildIssueMarkdownForFinding,
  exportSingleFindingJson,
  exportSingleIssueMarkdown,
} from '@/src/lib/exporters';
import { mapOwaspToAsvs, SECURE_CODING_RULES } from '@/src/rules';
import { sanitizeExternalUrl } from '@/src/lib/sanitize';
import { TRIAGE_STATUS_OPTIONS, VEX_JUSTIFICATION_OPTIONS } from '@/src/lib/triage';
import { buildUpgradePlan, findStepForFinding } from '@/src/lib/upgrade-planner';
import {
  assessRepoFinding,
  EFFECT_CLASS_LABELS,
  explainEffectClass,
  formatAivssScore,
  resolveAgenticProfile,
} from '@/src/lib/aivss';
import { LIFECYCLE_META, SEVERITY_TEXT } from '@/src/lib/finding-display';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  ParsedPackage,
  RadarVulnerability,
  TriageNote,
  TriageStatus,
  UserRole,
  VexJustification,
} from '@/src/types/vulnlens';
import { cvssSourceLabel } from '@/src/lib/cvss';
import { cn } from '@/src/lib/utils';

interface FindingDetailDrawerProps {
  finding: CorrelatedFinding | RadarVulnerability | null;
  userRole?: UserRole;
  triageNote?: TriageNote;
  onClose: () => void;
  onSaveTriageNote: (note: TriageNote) => void;
  onOpenComparatorRule: (ruleId: string) => void;
  onCheckLatestVersion?: (packageName: string, ecosystem: string) => void;
  /** All findings and the parsed inventory, used to work out the fix (and what else it fixes). */
  allFindings?: readonly CorrelatedFinding[];
  packages?: readonly ParsedPackage[];
  /** Active OWASP AIVSS v1.0 agentic profile, when configured for this repo. */
  agenticProfile?: AgenticProfileSetting | null;
}

function isCorrelatedFinding(
  item: CorrelatedFinding | RadarVulnerability
): item is CorrelatedFinding {
  return 'lifecycleState' in item;
}

export function FindingDetailDrawer({
  finding,
  userRole,
  triageNote,
  onClose,
  onSaveTriageNote,
  onOpenComparatorRule,
  onCheckLatestVersion,
  allFindings,
  packages,
  agenticProfile,
}: FindingDetailDrawerProps) {
  const [status, setStatus] = useState<TriageStatus>('OPEN');
  const [owner, setOwner] = useState('');
  const [noteText, setNoteText] = useState('');
  const [vexJustification, setVexJustification] = useState<VexJustification | ''>('');
  const [waiverExpiresAt, setWaiverExpiresAt] = useState('');
  const [savedToast, setSavedToast] = useState(false);

  useEffect(() => {
    if (!finding) return;
    setStatus(triageNote?.status || 'OPEN');
    setOwner(
      triageNote?.owner ||
        (isCorrelatedFinding(finding) ? finding.vitRecord?.assignmentGroup || '' : '')
    );
    setNoteText(triageNote?.note || '');
    setVexJustification(triageNote?.vexJustification || '');
    setWaiverExpiresAt(triageNote?.waiverExpiresAt || '');
    setSavedToast(false);
  }, [finding, triageNote]);

  // The fix for this finding: planned over the findings for the same package only, so it also
  // reports how many other findings the same upgrade closes. Dismissed findings still get a fix here.
  const fixStep = useMemo(() => {
    if (!finding || !isCorrelatedFinding(finding)) return undefined;
    const samePackage = (allFindings ?? [finding]).filter(
      (f) => f.ecosystem === finding.ecosystem && f.packageName === finding.packageName
    );
    const steps = buildUpgradePlan(samePackage.length > 0 ? samePackage : [finding], {
      packages,
      includeWaived: true,
    });
    return findStepForFinding(steps, finding.id);
  }, [finding, allFindings, packages]);

  const parsedAgentic = useMemo(() => resolveAgenticProfile(agenticProfile), [agenticProfile]);

  const aivssAssessment = useMemo(() => {
    if (!parsedAgentic || !finding || !isCorrelatedFinding(finding)) return null;
    return assessRepoFinding(finding, parsedAgentic);
  }, [parsedAgentic, finding]);

  if (!finding) return null;

  const repoFinding = isCorrelatedFinding(finding) ? finding : null;
  const radarAlert = !isCorrelatedFinding(finding) ? finding : null;
  const matchedRule = finding.matchedRuleId
    ? SECURE_CODING_RULES.find((r) => r.id === finding.matchedRuleId)
    : undefined;
  const lifecycle = repoFinding ? LIFECYCLE_META[repoFinding.lifecycleState] : null;

  const epssScore =
    finding.epssScore ??
    (finding.kevEntry
      ? 0.94
      : finding.severity === 'CRITICAL'
      ? 0.65
      : finding.severity === 'HIGH'
      ? 0.29
      : 0.08);
  const epssPercentile =
    finding.epssPercentile ??
    (finding.kevEntry
      ? 99.6
      : finding.severity === 'CRITICAL'
      ? 97.5
      : finding.severity === 'HIGH'
      ? 91.0
      : 72.0);
  const owaspAsvs = finding.owaspAsvs || mapOwaspToAsvs(finding.owaspCategory);
  const affectedRange =
    finding.affectedRange ||
    (finding.fixedVersion ? `< ${finding.fixedVersion}` : 'Verify upstream advisory');

  const githubIssueMd = buildIssueMarkdownForFinding(finding, 'github', triageNote);
  const adoWorkItemMd = buildIssueMarkdownForFinding(finding, 'ado', triageNote);

  const handleSave = () => {
    onSaveTriageNote({
      findingId: finding.id,
      status,
      owner: owner.trim() || undefined,
      note: noteText.trim(),
      vexJustification:
        (status === 'FALSE_POSITIVE' || status === 'ACCEPTED_RISK') && vexJustification
          ? vexJustification
          : undefined,
      waiverExpiresAt:
        status === 'ACCEPTED_RISK' && /^\d{4}-\d{2}-\d{2}$/.test(waiverExpiresAt)
          ? waiverExpiresAt
          : undefined,
      updatedAt: new Date().toISOString(),
    });
    setSavedToast(true);
    setTimeout(() => setSavedToast(false), 2000);
  };

  const remediationSections = (
    <>
      {repoFinding && <FixSuggestion step={fixStep} hasFixedVersion={!!repoFinding.fixedVersion} />}

      {repoFinding?.manifestDiff && (
        <section className="space-y-2.5">
          <h3 className="text-xs font-semibold text-foreground">Copy-Ready Manifest Patch</h3>
          <ManifestUpgradeDiff
            filename={repoFinding.manifestDiff.filename}
            before={repoFinding.manifestDiff.before}
            after={repoFinding.manifestDiff.after}
            language={repoFinding.manifestDiff.language}
          />
        </section>
      )}

      {matchedRule && (
        <section className="space-y-3">
          <h3 className="text-xs font-semibold text-foreground">
            Secure Coding Remediation ({matchedRule.framework})
          </h3>
          <SideBySideCodeDiff
            vulnerableCode={matchedRule.vulnerableCode}
            remediatedCode={matchedRule.remediatedCode}
            language={matchedRule.language}
            compact
          />
          {matchedRule.securityVerification && (
            <div className="rounded-lg border border-border bg-muted/30 overflow-hidden">
              <div className="px-3.5 py-2 border-b border-border/70 flex flex-wrap items-center justify-between gap-2">
                <span className="text-[11px] font-semibold text-foreground">
                  Verify Your Fix ·{' '}
                  <span className="font-normal text-muted-foreground">
                    {matchedRule.securityVerification.toolLabel}
                  </span>
                </span>
                <div className="flex items-center gap-2">
                  <CopyButton
                    text={matchedRule.securityVerification.safeVerificationTest}
                    label="Copy Test"
                  />
                  <button
                    type="button"
                    onClick={() => onOpenComparatorRule(matchedRule.id)}
                    className="text-[11px] font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                  >
                    Full Playbook
                  </button>
                </div>
              </div>
              <pre
                tabIndex={0}
                className="px-3.5 py-2.5 text-[11px] font-mono text-foreground overflow-x-auto leading-relaxed bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {matchedRule.securityVerification.safeVerificationTest}
              </pre>
              <div className="px-3.5 py-2 border-t border-border/70 text-[11px] text-emerald-700 dark:text-emerald-400 leading-relaxed">
                <span className="font-semibold">Expected hardened result: </span>
                {matchedRule.securityVerification.expectedHardenedResult}
              </div>
            </div>
          )}
        </section>
      )}
    </>
  );

  return (
    <Sheet open={Boolean(finding)} onOpenChange={(open) => !open && onClose()}>
      <SheetContent className="w-full sm:max-w-2xl p-0">
        <SheetHeader className="bg-muted/40">
          <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <span className={cn('font-semibold', SEVERITY_TEXT[finding.severity])}>
              {finding.severity}
            </span>
            <span>·</span>
            <span className="font-mono tabular-nums text-foreground font-medium">
              CVSS {finding.cvssScore.toFixed(1)}
            </span>
            {aivssAssessment && (
              <>
                <span>·</span>
                <span className="font-mono tabular-nums font-medium text-violet-700 dark:text-violet-300">
                  AIVSS {formatAivssScore(aivssAssessment)} [{aivssAssessment.effectClass}]
                </span>
              </>
            )}
            <span>·</span>
            {lifecycle ? (
              <span className={cn('font-medium', lifecycle.colorClass)}>{lifecycle.label}</span>
            ) : (
              <span className="font-medium text-blue-700 dark:text-blue-400">
                Global Radar · {radarAlert?.source}
              </span>
            )}
            <span>·</span>
            <span>
              {finding.ecosystem}
              {repoFinding ? ` (${repoFinding.scope})` : ''}
            </span>
          </div>
          <SheetTitle className="font-mono text-lg text-foreground pt-1">
            {finding.cveId}
            {finding.advisoryId !== finding.cveId && (
              <span className="ml-2 text-xs font-normal text-muted-foreground">
                ({finding.advisoryId})
              </span>
            )}
          </SheetTitle>
          <SheetDescription className="text-muted-foreground text-xs leading-relaxed">
            {finding.title}
          </SheetDescription>
        </SheetHeader>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/30 px-3.5 py-2.5">
            <span className="text-xs font-medium text-muted-foreground">Quick Actions</span>
            <div className="flex flex-wrap items-center gap-2">
              {onCheckLatestVersion &&
                ['Maven', 'npm', 'PyPI', 'Go', 'crates.io', 'NuGet'].includes(finding.ecosystem) && (
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 px-2.5 text-[11px]"
                    onClick={() => onCheckLatestVersion(finding.packageName, finding.ecosystem)}
                  >
                    <Package className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                    <span>Check Latest Safe Version</span>
                  </Button>
                )}
              <CopyButton text={githubIssueMd} label="Copy GitHub Issue" />
              <CopyButton text={adoWorkItemMd} label="Copy Azure DevOps" />
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 px-2.5 text-[11px]"
                onClick={() => exportSingleIssueMarkdown(finding, 'github', triageNote)}
              >
                <FileText className="h-3 w-3 text-blue-600 dark:text-blue-400" />
                <span>.md</span>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-7 px-2.5 text-[11px]"
                onClick={() => exportSingleFindingJson(finding, triageNote)}
              >
                <FileJson className="h-3 w-3 text-muted-foreground" />
                <span>.json</span>
              </Button>
            </div>
          </div>

          {finding.kevEntry && (
            <div className="rounded-lg border border-rose-200 dark:border-rose-500/40 bg-rose-50 dark:bg-rose-950/30 p-4 space-y-2.5">
              <div className="flex items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-rose-700 dark:text-rose-300 font-semibold text-xs">
                  <ShieldAlert className="h-4 w-4 text-rose-600 dark:text-rose-400 shrink-0" />
                  <span>CISA Known Exploited Vulnerability (KEV)</span>
                </div>
                <span className="font-mono text-xs tabular-nums font-medium text-rose-700 dark:text-rose-200">
                  Due {finding.kevEntry.dueDate}
                </span>
              </div>
              <p className="text-xs text-rose-900/90 dark:text-rose-100/90 leading-relaxed">
                {finding.kevEntry.requiredAction}
              </p>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground pt-1.5 border-t border-rose-200/80 dark:border-rose-500/20">
                <span>
                  Ransomware Campaign Use:{' '}
                  <strong
                    className={
                      finding.kevEntry.knownRansomwareCampaignUse === 'Known'
                        ? 'text-rose-700 dark:text-rose-300'
                        : 'text-amber-700 dark:text-amber-300'
                    }
                  >
                    {finding.kevEntry.knownRansomwareCampaignUse}
                  </strong>
                </span>
                <span>·</span>
                <span className="font-mono tabular-nums">
                  Added {finding.kevEntry.dateAdded}
                </span>
              </div>
            </div>
          )}

          <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="rounded-lg border border-border bg-muted/30 p-3.5">
              <div className="text-[11px] text-muted-foreground">CVSS Base Score
                <span
                  className="ml-1.5 rounded bg-muted px-1 py-0.5 text-[9px] font-medium uppercase tracking-wide"
                  data-testid="cvss-source"
                >
                  {isCorrelatedFinding(finding) ? cvssSourceLabel(finding) : 'Score from advisory'}
                </span>
              </div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
                {finding.cvssScore.toFixed(1)}{' '}
                <span className={cn('text-xs font-semibold', SEVERITY_TEXT[finding.severity])}>
                  {finding.severity}
                </span>
              </div>
              {isCorrelatedFinding(finding) && finding.cvssSource === 'CVSS_VECTOR' && finding.cvssVector && (
                <div
                  className="mt-1 truncate font-mono text-[10px] text-muted-foreground"
                  title={finding.cvssVector}
                  data-testid="cvss-vector"
                >
                  {finding.cvssVector}
                </div>
              )}
            </div>

            <div className="rounded-lg border border-border bg-muted/30 p-3.5">
              <div className="text-[11px] text-muted-foreground">EPSS Probability
                <span className="ml-1.5 rounded bg-muted px-1 py-0.5 text-[9px] font-medium uppercase tracking-wide">
                  {'epssSource' in finding && finding.epssSource === 'FIRST_LIVE' ? 'Live · FIRST.org' : 'Estimated'}
                </span>
              </div>
              <div className="mt-1 font-mono text-lg font-semibold tabular-nums text-amber-700 dark:text-amber-400">
                {(epssScore * 100).toFixed(1)}%
                <span className="ml-1.5 text-[11px] font-normal text-muted-foreground">
                  P{epssPercentile.toFixed(0)}
                </span>
              </div>
            </div>

            <div className="rounded-lg border border-border bg-muted/30 p-3.5">
              <div className="text-[11px] text-muted-foreground">First Found &amp; Age</div>
              <div className="mt-1 font-mono text-base font-semibold tabular-nums text-foreground">
                {repoFinding ? `${repoFinding.agingDays ?? 0}d old` : radarAlert?.publishedAt.slice(0, 10)}
              </div>
              <div className="text-[11px] text-muted-foreground truncate">
                {repoFinding
                  ? `${repoFinding.firstFoundAt || 'Today'} (${repoFinding.firstFoundSource || 'Scan'})`
                  : 'Advisory published'}
              </div>
            </div>

            <div className="rounded-lg border border-border bg-muted/30 p-3.5">
              <div className="text-[11px] text-muted-foreground">
                {repoFinding ? 'SLA / Fix Effort' : 'Affected Range'}
              </div>
              {repoFinding ? (
                <>
                  <div
                    className={cn(
                      'mt-1 font-mono text-sm font-semibold tabular-nums',
                      repoFinding.slaDaysRemaining !== undefined && repoFinding.slaDaysRemaining < 0
                        ? 'text-rose-700 dark:text-rose-400'
                        : 'text-foreground'
                    )}
                  >
                    {repoFinding.slaDaysRemaining !== undefined
                      ? repoFinding.slaDaysRemaining < 0
                        ? `Overdue ${Math.abs(repoFinding.slaDaysRemaining)}d`
                        : `${repoFinding.slaDaysRemaining}d left`
                      : repoFinding.fixEffort}
                  </div>
                  <div className="text-[11px] text-muted-foreground truncate">
                    {repoFinding.fixEffort} · {affectedRange}
                  </div>
                </>
              ) : (
                <div className="mt-1.5 font-mono text-xs text-foreground break-words">
                  {affectedRange}
                </div>
              )}
            </div>
          </section>

          {userRole === 'dev' && remediationSections}

          {!aivssAssessment && parsedAgentic && repoFinding?.scope === 'dev' && (
            <p data-testid="aivss-dev-note" className="text-xs text-muted-foreground">
              OWASP AIVSS is not applied: this is a dev-only dependency, so it does not ship with the agent.
            </p>
          )}

          {aivssAssessment && parsedAgentic && (
            <section
              data-testid="aivss-drawer-card"
              aria-label="OWASP AIVSS v1.0 assessment"
              className="rounded-lg border border-violet-200 dark:border-violet-500/35 bg-violet-50/70 dark:bg-violet-950/25 p-4 space-y-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-xs font-semibold text-violet-900 dark:text-violet-200">
                    OWASP AIVSS v1.0
                  </span>
                  <span className="rounded bg-violet-100 dark:bg-violet-900/50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-violet-800 dark:text-violet-200">
                    {aivssAssessment.effectClass} · {EFFECT_CLASS_LABELS[aivssAssessment.effectClass]}
                  </span>
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
                    {aivssAssessment.asi}
                  </span>
                  {aivssAssessment.approximate && (
                    <span
                      className="rounded bg-amber-100 dark:bg-amber-900/40 px-1.5 py-0.5 text-[10px] font-medium text-amber-800 dark:text-amber-200"
                      title="Advisory did not include a CVSS v4.0 vector; score is an upper-bound approximation from base CVSS."
                    >
                      Approximate
                    </span>
                  )}
                </div>
                <div className="flex items-baseline gap-1.5 font-mono tabular-nums">
                  <span className="text-lg font-semibold text-violet-900 dark:text-violet-100">
                    {formatAivssScore(aivssAssessment)}
                  </span>
                  <span className="text-xs font-semibold text-violet-700 dark:text-violet-300">
                    {aivssAssessment.band}
                  </span>
                  {aivssAssessment.uplift !== null && aivssAssessment.uplift > 0 && (
                    <span className="text-[11px] text-muted-foreground">
                      (+{aivssAssessment.uplift.toFixed(1)} vs CVSS)
                    </span>
                  )}
                </div>
              </div>
              <p className="text-xs text-violet-950/90 dark:text-violet-100/90 leading-relaxed">
                {explainEffectClass(parsedAgentic)}
              </p>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground pt-1 border-t border-violet-200/70 dark:border-violet-500/20">
                <span className="font-mono break-all">{aivssAssessment.agenticVector}</span>
                {aivssAssessment.provisional && (
                  <span className="shrink-0">
                    Provisional ({aivssAssessment.unknownMetrics.length} unknown metric
                    {aivssAssessment.unknownMetrics.length === 1 ? '' : 's'})
                  </span>
                )}
              </div>
            </section>
          )}

          {repoFinding?.introducedBy && repoFinding.introducedBy.length > 0 && (
            <section
              data-testid="dependency-chain-card"
              aria-label="Transitive dependency chain"
              className="rounded-lg border border-border bg-muted/30 p-3.5 space-y-2"
            >
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-xs font-semibold text-foreground">
                  Why Is This Package Here? (Transitive Chain)
                </h3>
                <span className="text-[10px] font-medium text-muted-foreground">
                  Depth {repoFinding.introducedBy.length}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                <span className="rounded bg-background border border-border px-1.5 py-0.5 text-muted-foreground">
                  root
                </span>
                {repoFinding.introducedBy.map((parent, idx) => (
                  <span key={`${parent}-${idx}`} className="inline-flex items-center gap-1.5">
                    <ArrowRight className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                    <span className="rounded bg-background border border-border px-1.5 py-0.5 text-foreground">
                      {parent}
                    </span>
                  </span>
                ))}
                <ArrowRight className="h-3 w-3 text-muted-foreground" aria-hidden="true" />
                <span className="rounded bg-amber-100 dark:bg-amber-900/40 border border-amber-300 dark:border-amber-500/40 px-1.5 py-0.5 font-semibold text-amber-900 dark:text-amber-200">
                  {repoFinding.packageName}
                  {repoFinding.manifestVersion ? `@${repoFinding.manifestVersion}` : ''}
                </span>
              </div>
              <p className="text-[11px] text-muted-foreground">
                Introduced indirectly via{' '}
                <span className="font-mono text-foreground">{repoFinding.introducedBy[0]}</span>.
                Upgrading the direct parent often resolves this without manual overrides.
              </p>
            </section>
          )}

          {repoFinding ? (
            <section className="space-y-2.5">
              <h3 className="text-xs font-semibold text-foreground">Version Reconciliation Path</h3>
              <div className="rounded-lg border border-border bg-muted/30 p-4">
                <div className="font-mono text-xs text-muted-foreground mb-3">
                  {repoFinding.packageName}
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 items-center">
                  <div className="space-y-1">
                    <div className="text-[11px] text-muted-foreground">Git Manifest</div>
                    <div
                      className={cn(
                        'font-mono text-sm font-semibold tabular-nums',
                        repoFinding.lifecycleState === 'BUILD_DRIFT'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-foreground'
                      )}
                    >
                      {repoFinding.manifestVersion || 'Not in Git'}
                    </div>
                    <div className="text-[11px] text-muted-foreground truncate">
                      {repoFinding.manifestSource || '—'}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                      <ArrowRight className="h-3 w-3" />
                      <span>Built Artifact</span>
                    </div>
                    <div
                      className={cn(
                        'font-mono text-sm font-semibold tabular-nums',
                        repoFinding.artifactVersion
                          ? 'text-violet-700 dark:text-violet-400'
                          : 'text-muted-foreground'
                      )}
                    >
                      {repoFinding.artifactVersion || 'Not scanned'}
                    </div>
                    <div className="text-[11px] text-muted-foreground truncate">
                      {repoFinding.artifactRecord?.scanner || 'No export'}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                      <ArrowRight className="h-3 w-3" />
                      <span>ServiceNow VIT</span>
                    </div>
                    <div
                      className={cn(
                        'font-mono text-sm font-semibold tabular-nums',
                        repoFinding.vitVersion
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-amber-700 dark:text-amber-400'
                      )}
                    >
                      {repoFinding.vitVersion || 'Pre-VIT'}
                    </div>
                    <div className="text-[11px] text-muted-foreground truncate">
                      {repoFinding.vitRecord?.vitNumber || 'No VIT opened'}
                    </div>
                  </div>

                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                      <ArrowRight className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
                      <span>Target Patched</span>
                    </div>
                    <div className="font-mono text-sm font-semibold tabular-nums text-emerald-700 dark:text-emerald-400 break-all">
                      {repoFinding.fixedVersion || 'Verify upstream'}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      {repoFinding.lifecycleState === 'BUILD_DRIFT'
                        ? 'Rebuild & redeploy'
                        : 'Minimum safe target'}
                    </div>
                  </div>
                </div>
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">{repoFinding.summary}</p>
            </section>
          ) : (
            <section className="space-y-2">
              <h3 className="text-xs font-semibold text-foreground">Advisory Assessment</h3>
              <p className="text-xs text-muted-foreground leading-relaxed rounded-lg border border-border bg-muted/30 p-4">
                {finding.summary}
              </p>
            </section>
          )}

          {repoFinding?.vitRecord && (
            <section className="space-y-2.5">
              <h3 className="text-xs font-semibold text-foreground">
                ServiceNow Vulnerability Response (VIT)
              </h3>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-x-4 gap-y-3 rounded-lg border border-border bg-muted/30 p-4 text-xs">
                <div>
                  <div className="text-muted-foreground text-[11px]">VIT Number</div>
                  <div className="font-mono font-medium text-foreground mt-0.5">
                    {repoFinding.vitRecord.vitNumber}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground text-[11px]">Configuration Item (CI)</div>
                  <div className="font-mono text-blue-700 dark:text-blue-400 mt-0.5 truncate">
                    {repoFinding.vitRecord.configurationItem}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground text-[11px]">Assignment Group</div>
                  <div className="text-foreground mt-0.5">
                    {repoFinding.vitRecord.assignmentGroup}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground text-[11px]">VIT State</div>
                  <div className="text-foreground mt-0.5">{repoFinding.vitRecord.state}</div>
                </div>
                <div>
                  <div className="text-muted-foreground text-[11px]">SLA Due Date</div>
                  <div className="font-mono tabular-nums font-medium text-amber-700 dark:text-amber-400 mt-0.5">
                    {repoFinding.vitRecord.dueDate || '—'}
                  </div>
                </div>
                <div>
                  <div className="text-muted-foreground text-[11px]">First Found</div>
                  <div className="font-mono tabular-nums text-muted-foreground mt-0.5">
                    {repoFinding.vitRecord.firstFound || '—'}
                  </div>
                </div>
              </div>
            </section>
          )}

          <section className="space-y-2.5">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-foreground">
                OWASP Top 10:2021, ASVS 4.0 &amp; CWE Mapping
              </h3>
              {matchedRule && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-7 text-xs text-blue-700 dark:text-blue-400"
                  onClick={() => onOpenComparatorRule(matchedRule.id)}
                >
                  <Code2 className="h-3.5 w-3.5" />
                  <span>Open in Secure Code Fixes</span>
                </Button>
              )}
            </div>
            <div className="space-y-1.5 text-xs rounded-lg border border-border bg-muted/30 px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono font-semibold text-blue-700 dark:text-blue-400">
                  {finding.owaspCategory}
                </span>
                <span className="text-muted-foreground">—</span>
                <span className="text-foreground font-medium">{finding.owaspName}</span>
                <span className="text-muted-foreground">·</span>
                <span className="font-mono text-muted-foreground">{finding.cweIds.join(', ')}</span>
              </div>
              <div className="text-[11px] text-emerald-700 dark:text-emerald-400 font-mono">
                {owaspAsvs}
              </div>
            </div>
          </section>

          {userRole !== 'dev' && remediationSections}

          <section className="space-y-3 pt-3 border-t border-border">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-foreground">
                Local Triage Notes (IndexedDB)
              </h3>
              {savedToast && (
                <span className="inline-flex items-center gap-1.5 text-xs text-emerald-600 dark:text-emerald-400 font-medium">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Saved locally
                </span>
              )}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <label className="text-[11px] text-muted-foreground">Disposition</label>
                <Select value={status} onValueChange={(v) => setStatus(v as TriageStatus)}>
                  <SelectTrigger aria-label="Disposition">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {TRIAGE_STATUS_OPTIONS.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1">
                <label className="text-[11px] text-muted-foreground">Owner / Team</label>
                <Input
                  value={owner}
                  onChange={(e) => setOwner(e.target.value)}
                  placeholder="e.g. AppSec-Core"
                />
              </div>
            </div>

            {(status === 'FALSE_POSITIVE' || status === 'ACCEPTED_RISK') && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1">
                  <label className="text-[11px] text-muted-foreground">
                    CycloneDX VEX Justification
                  </label>
                  <Select
                    value={vexJustification || '__none__'}
                    onValueChange={(v) =>
                      setVexJustification(v === '__none__' ? '' : (v as VexJustification))
                    }
                  >
                    <SelectTrigger aria-label="CycloneDX VEX Justification">
                      <SelectValue placeholder="Optional VEX justification" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="__none__">None</SelectItem>
                      {VEX_JUSTIFICATION_OPTIONS.map((opt) => (
                        <SelectItem key={opt.value} value={opt.value}>
                          {opt.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                {status === 'ACCEPTED_RISK' && (
                  <div className="space-y-1">
                    <label
                      htmlFor="waiver-expires-at"
                      className="text-[11px] text-muted-foreground"
                    >
                      Waiver Expiry Date (Policy Gate)
                    </label>
                    <Input
                      id="waiver-expires-at"
                      type="date"
                      value={waiverExpiresAt}
                      onChange={(e) => setWaiverExpiresAt(e.target.value)}
                    />
                  </div>
                )}
              </div>
            )}

            <div className="space-y-1">
              <label className="text-[11px] text-muted-foreground">
                Reachability &amp; Remediation Notes
              </label>
              <Textarea
                value={noteText}
                onChange={(e) => setNoteText(e.target.value)}
                placeholder="Document exploitability, PR link, ServiceNow VIT sync status, or rebuild ticket..."
                rows={3}
              />
            </div>

            <div className="flex items-center justify-between">
              <span className="text-[11px] text-muted-foreground">
                {triageNote?.updatedAt
                  ? `Last saved ${new Date(triageNote.updatedAt).toLocaleString()}`
                  : 'Stored strictly in browser IndexedDB'}
              </span>
              <Button type="button" size="sm" onClick={handleSave}>
                <Save className="h-3.5 w-3.5" />
                <span>Save Note</span>
              </Button>
            </div>
          </section>

          {(() => {
            const safeRefs = finding.references
              .map((ref) => {
                const safeUrl = sanitizeExternalUrl(ref.url);
                return safeUrl ? { ...ref, url: safeUrl } : null;
              })
              .filter((r): r is { type: string; url: string } => Boolean(r));
            if (safeRefs.length === 0) return null;
            return (
              <section className="space-y-2 pt-3 border-t border-border">
                <h3 className="text-xs font-semibold text-muted-foreground">
                  External Advisory References
                </h3>
                <ul className="space-y-1.5">
                  {safeRefs.slice(0, 5).map((ref, idx) => (
                    <li key={idx}>
                      <a
                        href={ref.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1.5 text-xs text-blue-700 dark:text-blue-400 hover:underline break-all"
                      >
                        <ExternalLink className="h-3 w-3 shrink-0" />
                        <span>{ref.url}</span>
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            );
          })()}
        </div>
      </SheetContent>
    </Sheet>
  );
}
