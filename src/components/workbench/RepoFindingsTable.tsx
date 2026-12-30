import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowRight,
  ArrowUp,
  ArrowUpDown,
  Bot,
  Code2,
  Filter,
  FolderUp,
  Play,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import { Input } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import { TablePagination } from '@/src/components/ui/table-pagination';
import {
  getFindingRepoSource,
  getFindingVulnerabilityType,
} from '@/src/lib/executive-report';
import {
  buildBulkTriageNotes,
  TRIAGE_STATUS_OPTIONS,
  VEX_JUSTIFICATION_OPTIONS,
} from '@/src/lib/triage';
import {
  assessRepoFinding,
  formatAivssScore,
  resolveAgenticProfile,
  type AivssAssessment,
} from '@/src/lib/aivss';
import { LIFECYCLE_META, SEVERITY_TEXT } from '@/src/lib/finding-display';
import { cn } from '@/src/lib/utils';
import type {
  AgenticProfileSetting,
  CorrelatedFinding,
  TriageNote,
  TriageStatus,
  UserRole,
  VexJustification,
} from '@/src/types/vulnlens';

type SortField = 'cvss' | 'aivss' | 'age' | 'package';
type SortDirection = 'asc' | 'desc';

interface RepoFindingsTableProps {
  readonly userRole: UserRole;
  readonly findings: CorrelatedFinding[];
  readonly filteredFindings: CorrelatedFinding[];
  readonly triageNotes: Record<string, TriageNote>;
  readonly agenticProfile?: AgenticProfileSetting | null;
  readonly isScanning: boolean;
  readonly repoSearch: string;
  readonly severityFilter: string;
  readonly lifecycleFilter: string;
  readonly kevOnly: boolean;
  /** Show only findings whose AIVSS is (or, while provisional, could be) above their CVSS. */
  readonly agenticOnly?: boolean;
  readonly includeDevDeps: boolean;
  readonly ciFilter: string;
  readonly groupFilter: string;
  readonly stateFilter: string;
  readonly owaspFilter: string;
  readonly uniqueCis: string[];
  readonly uniqueGroups: string[];
  readonly uniqueStates: string[];
  readonly uniqueOwasp: string[];
  readonly hasActiveFilters: boolean;
  readonly onChangeRepoSearch: (v: string) => void;
  readonly onChangeSeverityFilter: (v: string) => void;
  readonly onChangeLifecycleFilter: (v: string) => void;
  readonly onToggleKevOnly: () => void;
  readonly onToggleAgenticOnly?: () => void;
  readonly onChangeIncludeDevDeps: (v: boolean) => void;
  readonly onChangeCiFilter: (v: string) => void;
  readonly onChangeGroupFilter: (v: string) => void;
  readonly onChangeStateFilter: (v: string) => void;
  readonly onChangeOwaspFilter: (v: string) => void;
  readonly onResetFilters: () => void;
  readonly onSelectDetail: (finding: CorrelatedFinding) => void;
  readonly onOpenComparatorRule: (ruleId: string) => void;
  readonly onLoadSampleSandbox: () => void;
  readonly onGoToUpload: () => void;
  readonly onBulkSaveTriageNotes?: (notes: readonly TriageNote[]) => void;
}

function getBusinessImpactText(f: CorrelatedFinding): string {
  if (f.kevEntry) {
    return `Actively exploited (CISA KEV) — mandatory fix by ${f.kevEntry.dueDate}`;
  }
  if (f.lifecycleState === 'BUILD_DRIFT') {
    return 'Patched in Git, but older vulnerable build is still running — trigger CI/CD redeploy';
  }
  if (f.lifecycleState === 'BASE_IMAGE_RISK') {
    return 'Outdated container base image increases runtime exposure — update Dockerfile FROM tag';
  }
  if (f.lifecycleState === 'PREDICTED_EARLY') {
    return 'Early warning before ServiceNow ticket opens — patch proactively in next sprint';
  }
  return f.title;
}

export const RepoFindingsTable = React.memo(function RepoFindingsTable({
  userRole,
  findings,
  filteredFindings,
  triageNotes,
  agenticProfile,
  isScanning,
  repoSearch,
  severityFilter,
  lifecycleFilter,
  kevOnly,
  agenticOnly = false,
  includeDevDeps,
  ciFilter,
  groupFilter,
  stateFilter,
  owaspFilter,
  uniqueCis,
  uniqueGroups,
  uniqueStates,
  uniqueOwasp,
  hasActiveFilters,
  onChangeRepoSearch,
  onChangeSeverityFilter,
  onChangeLifecycleFilter,
  onToggleKevOnly,
  onToggleAgenticOnly,
  onChangeIncludeDevDeps,
  onChangeCiFilter,
  onChangeGroupFilter,
  onChangeStateFilter,
  onChangeOwaspFilter,
  onResetFilters,
  onSelectDetail,
  onOpenComparatorRule,
  onLoadSampleSandbox,
  onGoToUpload,
  onBulkSaveTriageNotes,
}: RepoFindingsTableProps) {
  const [showAdvancedFilters, setShowAdvancedFilters] = useState(false);
  const [sortField, setSortField] = useState<SortField>('cvss');
  const [sortDir, setSortDir] = useState<SortDirection>('desc');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [bulkStatus, setBulkStatus] = useState<TriageStatus>('ACCEPTED_RISK');
  const [bulkOwner, setBulkOwner] = useState('');
  const [bulkVex, setBulkVex] = useState<VexJustification | ''>('');
  const [bulkWaiverDate, setBulkWaiverDate] = useState('');
  const [bulkNote, setBulkNote] = useState('');

  const parsedAgentic = useMemo(() => resolveAgenticProfile(agenticProfile), [agenticProfile]);

  const aivssById = useMemo(() => {
    const map = new Map<string, AivssAssessment>();
    if (!parsedAgentic) return map;
    for (const f of filteredFindings) {
      const assessment = assessRepoFinding(f, parsedAgentic);
      if (assessment) map.set(f.id, assessment);
    }
    return map;
  }, [filteredFindings, parsedAgentic]);

  useEffect(() => {
    if (!parsedAgentic && sortField === 'aivss') {
      setSortField('cvss');
    }
  }, [parsedAgentic, sortField]);

  const toggleSort = (field: SortField) => {
    setPage(1);
    if (sortField === field) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortField(field);
      setSortDir(field === 'package' ? 'asc' : 'desc');
    }
  };

  const renderSortIcon = (field: SortField) => {
    if (sortField !== field) return <ArrowUpDown className="h-3 w-3 opacity-60" />;
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3 w-3 text-blue-600 dark:text-blue-400" />
    ) : (
      <ArrowDown className="h-3 w-3 text-blue-600 dark:text-blue-400" />
    );
  };

  const sortedFindings = useMemo(() => {
    const dir = sortDir === 'asc' ? 1 : -1;
    return [...filteredFindings].sort((a, b) => {
      if (sortField === 'aivss' && parsedAgentic) {
        const aScore = aivssById.get(a.id)?.aivss ?? a.cvssScore;
        const bScore = aivssById.get(b.id)?.aivss ?? b.cvssScore;
        return (aScore - bScore) * dir;
      }
      if (sortField === 'age') {
        return ((a.agingDays ?? 0) - (b.agingDays ?? 0)) * dir;
      }
      if (sortField === 'package') {
        return a.packageName.localeCompare(b.packageName) * dir;
      }
      return (a.cvssScore - b.cvssScore) * dir;
    });
  }, [filteredFindings, sortDir, sortField, parsedAgentic, aivssById]);

  // Reset pagination cleanly when filters, role, or dataset shrink
  useEffect(() => {
    setPage(1);
  }, [filteredFindings.length, userRole, repoSearch, severityFilter, lifecycleFilter, kevOnly, agenticOnly]);

  const totalPages = Math.max(1, Math.ceil(sortedFindings.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedFindings = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return sortedFindings.slice(start, start + pageSize);
  }, [sortedFindings, safePage, pageSize]);

  useEffect(() => {
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const validIds = new Set(findings.map((f) => f.id));
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (validIds.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [findings]);

  const allOnPageSelected =
    pagedFindings.length > 0 && pagedFindings.every((f) => selectedIds.has(f.id));

  const toggleSelectAllOnPage = () => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allOnPageSelected) {
        for (const f of pagedFindings) next.delete(f.id);
      } else {
        for (const f of pagedFindings) next.add(f.id);
      }
      return next;
    });
  };

  const toggleSelectOne = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleApplyBulkTriage = () => {
    if (!onBulkSaveTriageNotes || selectedIds.size === 0) return;
    const notes = buildBulkTriageNotes({
      findingIds: [...selectedIds],
      existingNotes: triageNotes,
      status: bulkStatus,
      owner: bulkOwner,
      note: bulkNote,
      vexJustification: bulkVex,
      waiverExpiresAt: bulkWaiverDate,
    });
    if (notes.length > 0) {
      onBulkSaveTriageNotes(notes);
    }
    setSelectedIds(new Set());
    setBulkNote('');
  };

  const handleRowKeyDown = (
    e: React.KeyboardEvent<HTMLTableRowElement>,
    finding: CorrelatedFinding
  ) => {
    if ((e.target as HTMLElement | null)?.tagName === 'INPUT') return;
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelectDetail(finding);
    }
  };

  if (findings.length === 0 && !isScanning) {
    return (
      <div className="rounded-lg border border-dashed border-border bg-card p-10 text-center space-y-4">
        <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-blue-50 dark:bg-blue-500/15 text-blue-600 dark:text-blue-400">
          <FolderUp className="h-5 w-5" />
        </div>
        <div className="space-y-1 max-w-md mx-auto">
          <h2 className="text-base font-semibold text-foreground text-balance">
            No Codebase Manifests or ServiceNow VITs Loaded Yet
          </h2>
          <p className="text-xs text-muted-foreground leading-relaxed">
            Upload your local <span className="font-mono">pom.xml</span>,{' '}
            <span className="font-mono">package.json</span>,{' '}
            <span className="font-mono">requirements.txt</span>,{' '}
            <span className="font-mono">Dockerfile</span>, or ServiceNow VIT CSV — or evaluate
            immediately with our bundled enterprise sandbox.
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-center gap-2.5 pt-1">
          <Button type="button" onClick={onLoadSampleSandbox}>
            <Play className="h-3.5 w-3.5" />
            <span>Load Sample Enterprise Repo + VIT Dump</span>
          </Button>
          <Button type="button" variant="outline" onClick={onGoToUpload}>
            <FolderUp className="h-3.5 w-3.5" />
            <span>Upload Local Files</span>
          </Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-card p-3.5 space-y-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <Input
              value={repoSearch}
              onChange={(e) => onChangeRepoSearch(e.target.value)}
              placeholder="Search CVE, package, VIT ticket, CI, or team..."
              aria-label="Search repository findings"
              className="pl-8"
            />
          </div>

          <div className="w-36">
            <Select value={severityFilter} onValueChange={onChangeSeverityFilter}>
              <SelectTrigger aria-label="Filter by severity">
                <SelectValue placeholder="Severity" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Severities</SelectItem>
                <SelectItem value="CRITICAL">Critical</SelectItem>
                <SelectItem value="HIGH">High</SelectItem>
                <SelectItem value="MEDIUM">Medium</SelectItem>
                <SelectItem value="LOW">Low</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <div className="w-44">
            <Select value={lifecycleFilter} onValueChange={onChangeLifecycleFilter}>
              <SelectTrigger aria-label="Filter by lifecycle state">
                <SelectValue placeholder="Lifecycle" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Lifecycle States</SelectItem>
                <SelectItem value="PREDICTED_EARLY">Predicted Early (Pre-VIT)</SelectItem>
                <SelectItem value="ACTIVE_VIT">Active ServiceNow VIT</SelectItem>
                <SelectItem value="BUILD_DRIFT">Build Drift Detected</SelectItem>
                <SelectItem value="BASE_IMAGE_RISK">Container Base Image</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <Button
            type="button"
            variant={kevOnly ? 'destructive' : 'outline'}
            size="sm"
            aria-pressed={kevOnly}
            onClick={onToggleKevOnly}
            className="whitespace-nowrap shrink-0"
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>CISA KEV Only</span>
          </Button>

          {parsedAgentic && onToggleAgenticOnly && (
            <Button
              type="button"
              variant={agenticOnly ? 'secondary' : 'outline'}
              size="sm"
              aria-pressed={agenticOnly}
              onClick={onToggleAgenticOnly}
              className="whitespace-nowrap shrink-0"
              title="Show findings whose OWASP AIVSS score is, or could be, higher than CVSS because of the repo's Agentic AI profile"
              data-testid="agentic-only-filter"
            >
              <Bot className="h-3.5 w-3.5" />
              <span>Raised by AI context</span>
            </Button>
          )}

          <Button
            type="button"
            variant={showAdvancedFilters ? 'secondary' : 'outline'}
            size="sm"
            aria-expanded={showAdvancedFilters}
            onClick={() => setShowAdvancedFilters((prev) => !prev)}
            className="whitespace-nowrap shrink-0"
          >
            <Filter className="h-3.5 w-3.5" />
            <span>More Filters</span>
          </Button>

          {hasActiveFilters && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={onResetFilters}
              className="text-muted-foreground whitespace-nowrap shrink-0"
            >
              <X className="h-3.5 w-3.5" />
              <span>Reset</span>
            </Button>
          )}
        </div>

        {showAdvancedFilters && (() => {
          const hasServiceNowFilters =
            uniqueCis.length > 0 || uniqueGroups.length > 0 || uniqueStates.length > 0;
          return (
            <div
              className={cn(
                'grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-3 border-t border-border',
                hasServiceNowFilters && 'lg:grid-cols-5'
              )}
            >
              {hasServiceNowFilters && (
                <>
                  <Select value={ciFilter} onValueChange={onChangeCiFilter}>
                    <SelectTrigger aria-label="Filter by ServiceNow CI">
                      <SelectValue placeholder="ServiceNow CI" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL">All Config Items (CI)</SelectItem>
                      {uniqueCis.map((ci) => (
                        <SelectItem key={ci} value={ci}>
                          {ci}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>

                  <Select value={groupFilter} onValueChange={onChangeGroupFilter}>
                    <SelectTrigger aria-label="Filter by assignment group">
                      <SelectValue placeholder="Assignment Group" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL">All Assignment Groups</SelectItem>
                      {uniqueGroups.map((grp) => (
                        <SelectItem key={grp} value={grp}>
                          {grp}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>

                  <Select value={stateFilter} onValueChange={onChangeStateFilter}>
                    <SelectTrigger aria-label="Filter by VIT state">
                      <SelectValue placeholder="VIT State" />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="ALL">All VIT States</SelectItem>
                      {uniqueStates.map((st) => (
                        <SelectItem key={st} value={st}>
                          {st}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </>
              )}

              <Select value={owaspFilter} onValueChange={onChangeOwaspFilter}>
                <SelectTrigger aria-label="Filter by OWASP category">
                  <SelectValue placeholder="OWASP Top 10" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="ALL">All OWASP Categories</SelectItem>
                  {uniqueOwasp.map((cat) => (
                    <SelectItem key={cat} value={cat}>
                      {cat}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <label className="inline-flex items-center gap-2 px-3 py-1.5 rounded-md border border-border bg-muted/30 text-xs text-foreground cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={includeDevDeps}
                  onChange={(e) => onChangeIncludeDevDeps(e.target.checked)}
                  className="rounded border-input accent-blue-600"
                />
                <span>Show devDependencies</span>
              </label>
            </div>
          );
        })()}
      </div>

      {onBulkSaveTriageNotes && selectedIds.size > 0 && (
        <div
          role="region"
          aria-label="Bulk triage actions"
          data-testid="bulk-triage-bar"
          className="rounded-lg border border-blue-200 dark:border-blue-500/40 bg-blue-50/60 dark:bg-blue-950/25 p-3 space-y-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-foreground">
              {selectedIds.size} finding{selectedIds.size === 1 ? '' : 's'} selected
            </span>
            <div className="flex items-center gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setSelectedIds(new Set())}
              >
                Clear
              </Button>
              <Button type="button" size="sm" onClick={handleApplyBulkTriage}>
                Apply to {selectedIds.size}
              </Button>
            </div>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
            <Select value={bulkStatus} onValueChange={(v) => setBulkStatus(v as TriageStatus)}>
              <SelectTrigger aria-label="Bulk disposition" className="h-8 text-xs bg-card">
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
            <Input
              aria-label="Bulk owner"
              value={bulkOwner}
              onChange={(e) => setBulkOwner(e.target.value)}
              placeholder="Owner (blank keeps existing)"
              className="h-8 text-xs bg-card"
            />
            {(bulkStatus === 'FALSE_POSITIVE' || bulkStatus === 'ACCEPTED_RISK') && (
              <Select
                value={bulkVex || '__none__'}
                onValueChange={(v) =>
                  setBulkVex(v === '__none__' ? '' : (v as VexJustification))
                }
              >
                <SelectTrigger aria-label="Bulk VEX justification" className="h-8 text-xs bg-card">
                  <SelectValue placeholder="VEX justification" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none__">VEX: Keep / None</SelectItem>
                  {VEX_JUSTIFICATION_OPTIONS.map((opt) => (
                    <SelectItem key={opt.value} value={opt.value}>
                      {opt.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
            {bulkStatus === 'ACCEPTED_RISK' && (
              <Input
                aria-label="Bulk waiver expiry date"
                type="date"
                value={bulkWaiverDate}
                onChange={(e) => setBulkWaiverDate(e.target.value)}
                className="h-8 text-xs bg-card"
              />
            )}
            <Input
              aria-label="Bulk triage note"
              value={bulkNote}
              onChange={(e) => setBulkNote(e.target.value)}
              placeholder="Note (blank keeps existing)"
              className="h-8 text-xs bg-card"
            />
          </div>
        </div>
      )}

      <div className="rounded-lg border border-border bg-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-muted/50 text-[11px] font-semibold tracking-wide text-muted-foreground">
                {onBulkSaveTriageNotes && (
                  <th className="py-2.5 pl-4 pr-1 w-8">
                    <input
                      type="checkbox"
                      checked={allOnPageSelected}
                      onChange={toggleSelectAllOnPage}
                      aria-label="Select all findings on this page"
                      className="rounded border-border cursor-pointer"
                    />
                  </th>
                )}
                <th className="py-2.5 px-4 whitespace-nowrap">
                  <div className="inline-flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => toggleSort('cvss')}
                      className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                    >
                      <span>Severity &amp; CVSS</span>
                      {renderSortIcon('cvss')}
                    </button>
                    {parsedAgentic && (
                      <button
                        type="button"
                        onClick={() => toggleSort('aivss')}
                        className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold text-violet-700 dark:text-violet-300 hover:bg-violet-100 dark:hover:bg-violet-900/40 cursor-pointer"
                        title="Sort findings by OWASP AIVSS v1.0 score"
                      >
                        <span>AIVSS</span>
                        {renderSortIcon('aivss')}
                      </button>
                    )}
                  </div>
                </th>
                {userRole === 'dev' && (
                  <>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('package')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>Package &amp; CVE</span>
                        {renderSortIcon('package')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Version Upgrade</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Action &amp; Effort</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('age')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>First Found &amp; Age</span>
                        {renderSortIcon('age')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Secure Code</th>
                  </>
                )}
                {userRole === 'architect' && (
                  <>
                    <th className="py-2.5 px-4 whitespace-nowrap">Component &amp; Ecosystem</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">OWASP Top 10 / ASVS</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Architectural Risk</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('age')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>First Found &amp; Age</span>
                        {renderSortIcon('age')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Recommended Target</th>
                  </>
                )}
                {userRole === 'po' && (
                  <>
                    <th className="py-2.5 px-4 whitespace-nowrap">Business Impact &amp; Component</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Owner / Team</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('age')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>First Found &amp; Age</span>
                        {renderSortIcon('age')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">SLA &amp; ServiceNow</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Status</th>
                  </>
                )}
                {userRole === 'manager' && (
                  <>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('package')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>Repo, Package &amp; Type</span>
                        {renderSortIcon('package')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Team &amp; VIT</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Fix Effort &amp; Target</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('age')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>First Found &amp; Age</span>
                        {renderSortIcon('age')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Status &amp; OWASP</th>
                  </>
                )}
                {userRole === 'seceng' && (
                  <>
                    <th className="py-2.5 px-4 whitespace-nowrap">CVE / EPSS</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Package &amp; Lineage</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Lifecycle &amp; KEV</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => toggleSort('age')}
                        className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                      >
                        <span>First Found &amp; Age</span>
                        {renderSortIcon('age')}
                      </button>
                    </th>
                    <th className="py-2.5 px-4 whitespace-nowrap">ServiceNow VIT / CI</th>
                  </>
                )}
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-xs">
              {isScanning ? (
                Array.from({ length: 5 }).map((_, idx) => (
                  <tr key={idx} aria-hidden="true">
                    {Array.from({ length: onBulkSaveTriageNotes ? 7 : 6 }).map((__, colIdx) => (
                      <td key={colIdx} className="py-3.5 px-4">
                        <div className="h-3.5 rounded bg-muted animate-pulse w-24" />
                      </td>
                    ))}
                  </tr>
                ))
              ) : sortedFindings.length === 0 ? (
                <tr>
                  <td colSpan={onBulkSaveTriageNotes ? 7 : 6} className="py-10 px-4 text-center text-muted-foreground">
                    No findings match the current filters.
                  </td>
                </tr>
              ) : (
                pagedFindings.map((f) => {
                  const note = triageNotes[f.id];
                  const lc = LIFECYCLE_META[f.lifecycleState];
                  const epssPct = (
                    (f.epssScore ??
                      (f.kevEntry ? 0.94 : f.severity === 'CRITICAL' ? 0.65 : 0.25)) * 100
                  ).toFixed(0);
                  const agingDays = f.agingDays ?? 0;
                  const isAged = agingDays >= 30;
                  const slaOverdue = f.slaDaysRemaining !== undefined && f.slaDaysRemaining < 0;
                  const slaSoon =
                    f.slaDaysRemaining !== undefined &&
                    f.slaDaysRemaining >= 0 &&
                    f.slaDaysRemaining <= 7;

                  const agingCell = (
                    <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                      <div className="flex items-center gap-1.5">
                        <span className="font-medium text-foreground">
                          {f.firstFoundAt || 'Today'}
                        </span>
                        <span className="text-muted-foreground" aria-hidden="true">
                          ·
                        </span>
                        <span
                          className={cn(
                            'font-semibold',
                            slaOverdue
                              ? 'text-rose-700 dark:text-rose-400'
                              : isAged
                              ? 'text-amber-700 dark:text-amber-400'
                              : 'text-muted-foreground'
                          )}
                        >
                          {agingDays}d
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground flex items-center gap-1.5">
                        <span>{f.firstFoundSource || 'Local Scan'}</span>
                        {slaOverdue && (
                          <span className="font-semibold text-rose-700 dark:text-rose-400">
                            · Overdue {Math.abs(f.slaDaysRemaining!)}d
                          </span>
                        )}
                        {slaSoon && (
                          <span className="font-semibold text-amber-700 dark:text-amber-400">
                            · Due {f.slaDaysRemaining}d
                          </span>
                        )}
                      </div>
                    </td>
                  );

                  return (
                    <tr
                      key={f.id}
                      tabIndex={0}
                      onClick={() => onSelectDetail(f)}
                      onKeyDown={(e) => handleRowKeyDown(e, f)}
                      aria-label={`Inspect ${f.cveId} in ${f.packageName}`}
                      className="hover:bg-muted/40 focus-visible:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring transition-colors cursor-pointer"
                    >
                      {onBulkSaveTriageNotes && (
                        <td
                          className="py-3 pl-4 pr-1 align-top w-8"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <input
                            type="checkbox"
                            checked={selectedIds.has(f.id)}
                            onChange={() => toggleSelectOne(f.id)}
                            aria-label={`Select ${f.cveId} in ${f.packageName}`}
                            className="rounded border-border cursor-pointer mt-0.5"
                          />
                        </td>
                      )}
                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <div className="flex items-center gap-1.5 font-mono tabular-nums">
                          <span className={cn('text-xs font-semibold', SEVERITY_TEXT[f.severity])}>
                            {f.severity}
                          </span>
                          <span className="text-muted-foreground" aria-hidden="true">
                            ·
                          </span>
                          <span className="text-xs text-foreground">{f.cvssScore.toFixed(1)}</span>
                        </div>
                        {(() => {
                          const aivss = aivssById.get(f.id);
                          if (!aivss) return null;
                          return (
                            <div
                              data-testid="finding-aivss-badge"
                              className="mt-0.5 font-mono tabular-nums text-[11px] font-medium text-violet-700 dark:text-violet-300"
                              title={`OWASP AIVSS v1.0 (${aivss.band}) · ${aivss.asi}${aivss.approximate ? ' · approximate' : ''}`}
                            >
                              AIVSS {formatAivssScore(aivss)}{' '}
                              <span className="text-[10px] opacity-80">[{aivss.effectClass}]</span>
                            </div>
                          );
                        })()}
                        {f.kevEntry && (
                          <div className="mt-0.5 text-[11px] font-semibold text-rose-700 dark:text-rose-400">
                            CISA KEV
                          </div>
                        )}
                      </td>

                      {userRole === 'dev' && (
                        <>
                          <td className="py-3 px-4 align-top">
                            <div className="font-mono font-medium text-foreground">
                              {f.packageName}
                            </div>
                            <div className="mt-0.5 text-[11px] text-muted-foreground">
                              <span className="font-mono">{f.cveId}</span> · {f.ecosystem} (
                              {f.scope})
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-xs tabular-nums">
                            <span className="text-muted-foreground">
                              {f.manifestVersion || f.artifactVersion || '—'}
                            </span>
                            <ArrowRight
                              className="inline h-3 w-3 mx-1.5 text-muted-foreground"
                              aria-hidden="true"
                            />
                            <span className="font-semibold text-emerald-700 dark:text-emerald-400">
                              {f.fixedVersion || 'Verify'}
                            </span>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className={cn('font-medium', lc.colorClass)}>
                              {f.fixEffort || 'Quick Patch'}
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              {f.manifestSource || f.artifactSource || 'Scan export'}
                            </div>
                          </td>
                          {agingCell}
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            {f.matchedRuleId ? (
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                className="h-7 text-[11px]"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onOpenComparatorRule(f.matchedRuleId!);
                                }}
                              >
                                <Code2 className="h-3 w-3 text-blue-600 dark:text-blue-400" />
                                <span>View Fix</span>
                              </Button>
                            ) : (
                              <span className="text-[11px] text-muted-foreground">
                                Manifest patch
                              </span>
                            )}
                          </td>
                        </>
                      )}

                      {userRole === 'architect' && (
                        <>
                          <td className="py-3 px-4 align-top">
                            <div className="font-mono font-medium text-foreground">
                              {f.packageName}
                            </div>
                            <div className="mt-0.5 text-[11px] text-muted-foreground">
                              {f.ecosystem} · {f.cveId}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top">
                            <div className="font-mono font-medium text-blue-700 dark:text-blue-400">
                              {f.owaspCategory}
                            </div>
                            <div className="text-[11px] text-muted-foreground truncate max-w-[200px]">
                              {f.owaspAsvs || f.owaspName}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className={cn('font-medium', lc.colorClass)}>{lc.short}</div>
                            <div className="text-[11px] text-muted-foreground">
                              {f.fixEffort || (f.scope === 'runtime' ? 'Runtime' : 'Dev')}
                            </div>
                          </td>
                          {agingCell}
                          <td className="py-3 px-4 align-top font-mono text-xs text-emerald-700 dark:text-emerald-400">
                            {f.fixedVersion || 'Verify upstream'}
                          </td>
                        </>
                      )}

                      {userRole === 'po' && (
                        <>
                          <td className="py-3 px-4 align-top max-w-sm">
                            <div className="font-medium text-foreground leading-snug">
                              {getBusinessImpactText(f)}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                              {f.packageName} ({f.cveId})
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className="font-medium text-foreground">
                              {note?.owner || f.vitRecord?.assignmentGroup || 'Unassigned'}
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              {f.vitRecord?.configurationItem || f.ecosystem}
                            </div>
                          </td>
                          {agingCell}
                          <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                            <div className="text-foreground">
                              {f.vitRecord?.vitNumber || 'Pre-VIT Warning'}
                            </div>
                            <div
                              className={cn(
                                'text-[11px]',
                                slaOverdue
                                  ? 'text-rose-700 dark:text-rose-400 font-semibold'
                                  : 'text-amber-700 dark:text-amber-400'
                              )}
                            >
                              Due: {f.slaDueDate || 'Next Sprint'}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <span className="text-xs font-medium text-foreground">
                              {note?.status
                                ? note.status.replace(/_/g, ' ')
                                : f.vitRecord?.state || 'Open'}
                            </span>
                          </td>
                        </>
                      )}

                      {userRole === 'manager' && (
                        <>
                          <td className="py-3 px-4 align-top max-w-sm">
                            <div className="font-mono font-medium text-foreground truncate">
                              {getFindingRepoSource(f)}
                            </div>
                            <div className="mt-0.5 text-[11px] text-muted-foreground flex flex-wrap items-center gap-1.5">
                              <span className={cn('font-medium', lc.colorClass)}>
                                {getFindingVulnerabilityType(f)}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono text-foreground/85">{f.packageName}</span>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono">{f.cveId}</span>
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className="font-medium text-foreground">
                              {note?.owner || f.vitRecord?.assignmentGroup || 'Unassigned / Pre-VIT'}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                              {f.vitRecord?.vitNumber || 'Pre-VIT Warning'} · {f.ecosystem}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div
                              className={cn(
                                'font-medium',
                                f.fixEffort === 'Quick Patch' || f.fixEffort === 'CI Rebuild'
                                  ? 'text-emerald-700 dark:text-emerald-400'
                                  : f.fixEffort === 'Major Upgrade'
                                  ? 'text-rose-700 dark:text-rose-400'
                                  : 'text-blue-700 dark:text-blue-400'
                              )}
                            >
                              {f.fixEffort || 'Quick Patch'}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                              {f.manifestVersion || f.artifactVersion || '—'} →{' '}
                              <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                                {f.fixedVersion || 'Verify'}
                              </span>
                            </div>
                          </td>
                          {agingCell}
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className="font-medium text-foreground">
                              {note?.status
                                ? note.status.replace(/_/g, ' ')
                                : f.vitRecord?.state || 'Open'}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                              {f.owaspCategory}
                              {f.slaDueDate ? ` · Due ${f.slaDueDate}` : ''}
                            </div>
                          </td>
                        </>
                      )}

                      {userRole === 'seceng' && (
                        <>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className="font-mono font-semibold text-foreground">
                              {f.cveId}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-amber-700 dark:text-amber-400">
                              EPSS {f.epssSource === 'FIRST_LIVE' ? '' : '~'}{epssPct}%{f.epssSource === 'FIRST_LIVE' ? ' (live)' : ' (est.)'} · {f.cweIds[0] || f.owaspCategory}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top">
                            <div className="font-mono font-medium text-foreground">
                              {f.packageName}
                            </div>
                            <div className="mt-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                              Git {f.manifestVersion || '—'} → Art {f.artifactVersion || '—'} → Fix{' '}
                              <span className="text-emerald-700 dark:text-emerald-400">
                                {f.fixedVersion || 'TBD'}
                              </span>
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className={cn('font-medium', lc.colorClass)}>{lc.short}</div>
                            <div className="text-[11px] text-muted-foreground">
                              {f.kevEntry
                                ? `KEV Due ${f.kevEntry.dueDate}`
                                : f.advisorySource.replace(/_/g, ' ')}
                            </div>
                          </td>
                          {agingCell}
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className="font-mono text-foreground">
                              {f.vitRecord?.vitNumber || 'Pre-VIT'}
                            </div>
                            <div className="text-[11px] text-muted-foreground truncate max-w-[170px]">
                              {f.vitRecord
                                ? `${f.vitRecord.configurationItem} · ${f.vitRecord.assignmentGroup}`
                                : note?.status || 'Not ticketed'}
                            </div>
                          </td>
                        </>
                      )}
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        {!isScanning && (
          <TablePagination
            totalItems={sortedFindings.length}
            page={safePage}
            pageSize={pageSize}
            itemLabel="findings"
            onPageChange={setPage}
            onPageSizeChange={(nextSize) => {
              setPageSize(nextSize);
              setPage(1);
            }}
          />
        )}
      </div>
    </div>
  );
});
