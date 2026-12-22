import React, { useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Globe,
  Loader2,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/src/components/ui/dialog';
import { Input } from '@/src/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/src/components/ui/select';
import { TablePagination } from '@/src/components/ui/table-pagination';
import { CountdownLabel } from '@/src/components/ui/countdown-label';
import type { LiveGlobalSearchResult, SourceFetchStatus } from '@/src/lib/threat-radar';
import { cn } from '@/src/lib/utils';
import type {
  IntelligenceSource,
  NetworkMode,
  RadarEcosystem,
  RadarVulnerability,
  RefreshIntervalMinutes,
  Severity,
  TechStackProfile,
} from '@/src/types/vulnlens';

export const ALL_ECOSYSTEMS: readonly RadarEcosystem[] = [
  'Cloud / IaC',
  'npm',
  'PyPI',
  'Maven',
  'Go',
  'crates.io',
  'NuGet',
  'Debian',
  'Alpine',
];

const SEVERITY_TEXT: Readonly<Record<Severity, string>> = {
  CRITICAL: 'text-rose-700 dark:text-rose-400',
  HIGH: 'text-amber-700 dark:text-amber-400',
  MEDIUM: 'text-blue-700 dark:text-blue-400',
  LOW: 'text-muted-foreground',
};

const QUICK_GLOBAL_QUERIES = [
  'hashicorp',
  'azure',
  'kubernetes',
  'terraform',
  'aws',
  'spring',
  'next.js',
  'django',
  'openssl',
] as const;

interface GlobalThreatRadarPanelProps {
  readonly filteredRadar: RadarVulnerability[];
  readonly repoCveSet: ReadonlySet<string>;
  readonly repoPackageSet: ReadonlySet<string>;
  readonly intelligenceSource: IntelligenceSource;
  readonly networkMode: NetworkMode;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly nextRefreshAt: number | null;
  readonly profiles: TechStackProfile[];
  readonly activeProfileId: string;
  readonly isRadarSyncing: boolean;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly liveSearchResult: LiveGlobalSearchResult | null;
  readonly isLiveSearching: boolean;
  readonly radarSearch: string;
  readonly radarEcosystem: string;
  readonly radarSeverity: string;
  readonly radarKevOnly: boolean;
  readonly onChangeRadarSearch: (v: string) => void;
  readonly onChangeRadarEcosystem: (v: string) => void;
  readonly onChangeRadarSeverity: (v: string) => void;
  readonly onToggleRadarKevOnly: () => void;
  readonly onChangeIntelligenceSource: (source: IntelligenceSource) => void;
  readonly onChangeRefreshInterval: (mins: RefreshIntervalMinutes) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onRunLiveGlobalSearch: (
    query: string,
    ecosystem?: 'ALL' | RadarEcosystem
  ) => void;
  readonly onClearLiveSearch: () => void;
  readonly onSelectProfile: (id: string) => void;
  readonly onCreateProfile: (profile: TechStackProfile) => void;
  readonly onDeleteProfile: (id: string) => void;
  readonly onSelectDetail: (item: RadarVulnerability) => void;
}

export const GlobalThreatRadarPanel = React.memo(function GlobalThreatRadarPanel({
  filteredRadar,
  repoCveSet,
  repoPackageSet,
  intelligenceSource,
  networkMode,
  refreshIntervalMinutes,
  nextRefreshAt,
  profiles,
  activeProfileId,
  isRadarSyncing,
  radarLastSyncedAt,
  radarStatuses,
  liveSearchResult,
  isLiveSearching,
  radarSearch,
  radarEcosystem,
  radarSeverity,
  radarKevOnly,
  onChangeRadarSearch,
  onChangeRadarEcosystem,
  onChangeRadarSeverity,
  onToggleRadarKevOnly,
  onChangeIntelligenceSource,
  onChangeRefreshInterval,
  onRefreshRadarNow,
  onRunLiveGlobalSearch,
  onClearLiveSearch,
  onSelectProfile,
  onCreateProfile,
  onDeleteProfile,
  onSelectDetail,
}: GlobalThreatRadarPanelProps) {
  const [profileDialogOpen, setProfileDialogOpen] = useState(false);
  const [newProfileName, setNewProfileName] = useState('');
  const [newProfileDesc, setNewProfileDesc] = useState('');
  const [newProfileEcosystems, setNewProfileEcosystems] = useState<RadarEcosystem[]>([
    'npm',
    'Maven',
  ]);
  const [sortBy, setSortBy] = useState<'cvss' | 'epss' | 'published' | 'modified'>('published');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [freshnessWindow, setFreshnessWindow] = useState<'ALL' | '24H' | '7D'>('ALL');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const formatRelativeAge = (iso: string): string => {
    const ts = Date.parse(iso);
    if (!Number.isFinite(ts)) return iso.slice(0, 10);
    const diffMs = Date.now() - ts;
    if (diffMs < 0) return 'Just now';
    const mins = Math.floor(diffMs / 60_000);
    if (mins < 60) return `${Math.max(1, mins)}m ago`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ago`;
    const days = Math.floor(hours / 24);
    if (days < 30) return `${days}d ago`;
    return iso.slice(0, 10);
  };

  const toggleSort = (field: 'cvss' | 'epss' | 'published' | 'modified') => {
    setPage(1);
    if (sortBy === field) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(field);
      setSortDir('desc');
    }
  };

  const renderSortIcon = (field: 'cvss' | 'epss' | 'published' | 'modified') => {
    if (sortBy !== field) return <ArrowUpDown className="h-3 w-3 opacity-60" />;
    return sortDir === 'asc' ? (
      <ArrowUp className="h-3 w-3 text-blue-600 dark:text-blue-400" />
    ) : (
      <ArrowDown className="h-3 w-3 text-blue-600 dark:text-blue-400" />
    );
  };

  const last24hCount = useMemo(() => {
    const cutoff = Date.now() - 24 * 3600 * 1000;
    return filteredRadar.filter((item) => {
      const ts = Math.max(Date.parse(item.publishedAt) || 0, Date.parse(item.modifiedAt) || 0);
      return ts >= cutoff;
    }).length;
  }, [filteredRadar]);

  const sortedRadar = useMemo(() => {
    const cutoff =
      freshnessWindow === '24H'
        ? Date.now() - 24 * 3600 * 1000
        : freshnessWindow === '7D'
        ? Date.now() - 7 * 24 * 3600 * 1000
        : 0;
    const windowFiltered =
      cutoff > 0
        ? filteredRadar.filter((item) => {
            const ts = Math.max(Date.parse(item.publishedAt) || 0, Date.parse(item.modifiedAt) || 0);
            return ts >= cutoff;
          })
        : filteredRadar;

    const dir = sortDir === 'asc' ? 1 : -1;
    return [...windowFiltered].sort((a, b) => {
      if (sortBy === 'epss') return (a.epssScore - b.epssScore) * dir;
      if (sortBy === 'published') {
        const tsA = Date.parse(a.publishedAt || a.modifiedAt) || 0;
        const tsB = Date.parse(b.publishedAt || b.modifiedAt) || 0;
        return (tsA - tsB) * dir;
      }
      if (sortBy === 'modified') {
        const tsA = Math.max(Date.parse(a.modifiedAt) || 0, Date.parse(a.publishedAt) || 0);
        const tsB = Math.max(Date.parse(b.modifiedAt) || 0, Date.parse(b.publishedAt) || 0);
        return (tsA - tsB) * dir;
      }
      return (a.cvssScore - b.cvssScore) * dir;
    });
  }, [filteredRadar, freshnessWindow, sortBy, sortDir]);

  useEffect(() => {
    setPage(1);
  }, [
    filteredRadar.length,
    activeProfileId,
    radarEcosystem,
    radarSeverity,
    radarKevOnly,
    freshnessWindow,
    liveSearchResult?.query,
  ]);

  const totalPages = Math.max(1, Math.ceil(sortedRadar.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedRadar = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return sortedRadar.slice(start, start + pageSize);
  }, [sortedRadar, safePage, pageSize]);

  const handleSaveProfile = () => {
    const trimmed = newProfileName.trim();
    if (!trimmed || newProfileEcosystems.length === 0) return;
    const created: TechStackProfile = {
      id: `profile-custom-${Date.now()}`,
      name: trimmed,
      description: newProfileDesc.trim() || `Custom stack (${newProfileEcosystems.join(', ')})`,
      ecosystems: newProfileEcosystems,
      isBuiltIn: false,
    };
    onCreateProfile(created);
    onSelectProfile(created.id);
    setNewProfileName('');
    setNewProfileDesc('');
    setProfileDialogOpen(false);
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-card p-4 space-y-3.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-muted-foreground">Intel Source:</span>
            <div className="w-60">
              <Select
                value={intelligenceSource}
                onValueChange={(v) => onChangeIntelligenceSource(v as IntelligenceSource)}
              >
                <SelectTrigger className="h-8 text-xs" aria-label="Intelligence source">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="UNIFIED">Unified (GHSA + NVD + OSV + KEV)</SelectItem>
                  <SelectItem value="GHSA">GitHub Advisories (GHSA Live)</SelectItem>
                  <SelectItem value="NVD">NIST NVD 2.0 (Newest 24h)</SelectItem>
                  <SelectItem value="OSV">OSV.dev Ecosystem Feed</SelectItem>
                  <SelectItem value="CISA_KEV">CISA KEV Live Catalog</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="w-32">
              <Select
                value={String(refreshIntervalMinutes)}
                onValueChange={(v) =>
                  onChangeRefreshInterval(Number(v) as RefreshIntervalMinutes)
                }
                disabled={networkMode === 'AIR_GAPPED'}
              >
                <SelectTrigger className="h-8 text-xs" aria-label="Radar refresh interval">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="0">Manual Sync</SelectItem>
                  <SelectItem value="5">Every 5 mins</SelectItem>
                  <SelectItem value="15">Every 15 mins</SelectItem>
                  <SelectItem value="30">Every 30 mins</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={onRefreshRadarNow}
              disabled={isRadarSyncing}
              className="h-8 whitespace-nowrap shrink-0"
            >
              <RefreshCw className={cn('h-3.5 w-3.5', isRadarSyncing && 'animate-spin')} />
              <span className="font-mono tabular-nums">
                <CountdownLabel
                  nextRefreshAt={
                    networkMode === 'LIVE_OSV' && refreshIntervalMinutes > 0 ? nextRefreshAt : null
                  }
                  prefix="Refresh ("
                  suffix=")"
                  fallback="Refresh Now"
                />
              </span>
            </Button>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-[11px] text-muted-foreground">
            {radarStatuses.map((st) => (
              <span key={st.source} title={st.detail} className="font-mono">
                {st.source}:{' '}
                <strong
                  className={cn(
                    st.state === 'live'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-foreground'
                  )}
                >
                  {st.state === 'live'
                    ? 'Live'
                    : st.state === 'cached'
                    ? 'Cached'
                    : st.state === 'offline'
                    ? 'Offline'
                    : 'Snapshot'}
                </strong>
              </span>
            ))}
            {radarLastSyncedAt && (
              <span className="tabular-nums">
                Synced {new Date(radarLastSyncedAt).toLocaleTimeString()}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 pt-3 border-t border-border">
          <span className="text-xs font-medium text-muted-foreground mr-1">Tech Stack:</span>
          {profiles.map((p) => {
            const isActive = p.id === activeProfileId;
            return (
              <div key={p.id} className="inline-flex items-center">
                <button
                  type="button"
                  aria-pressed={isActive}
                  onClick={() => onSelectProfile(p.id)}
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap',
                    isActive
                      ? 'border-blue-600 dark:border-blue-400 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300'
                      : 'border-border bg-background text-muted-foreground hover:text-foreground hover:bg-muted/50'
                  )}
                >
                  <span>{p.name}</span>
                </button>
                {!p.isBuiltIn && (
                  <button
                    type="button"
                    onClick={() => onDeleteProfile(p.id)}
                    title={`Delete ${p.name}`}
                    aria-label={`Delete ${p.name}`}
                    className="ml-0.5 p-1 text-muted-foreground hover:text-rose-600 dark:hover:text-rose-400 cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" />
                  </button>
                )}
              </div>
            );
          })}

          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 px-2 text-xs text-blue-700 dark:text-blue-400 whitespace-nowrap shrink-0"
            onClick={() => setProfileDialogOpen(true)}
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Save Custom Stack</span>
          </Button>
        </div>
      </div>

      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <form
            className="relative flex-1 min-w-[240px] flex items-center gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              if (radarSearch.trim()) {
                onRunLiveGlobalSearch(
                  radarSearch,
                  radarEcosystem === 'ALL' ? 'ALL' : (radarEcosystem as RadarEcosystem)
                );
              }
            }}
          >
            <div className="relative flex-1">
              <Search className="h-3.5 w-3.5 text-muted-foreground absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                value={radarSearch}
                onChange={(e) => {
                  onChangeRadarSearch(e.target.value);
                  if (!e.target.value.trim() && liveSearchResult) {
                    onClearLiveSearch();
                  }
                }}
                placeholder="Query cloud/IaC (hashicorp, azure, kubernetes), framework, package, or CVE ID..."
                aria-label="Search global threat radar"
                className="pl-8 bg-card"
              />
            </div>
            <Button
              type="submit"
              size="sm"
              disabled={!radarSearch.trim() || isLiveSearching}
              className="whitespace-nowrap shrink-0"
              title="Query live OSV.dev and NIST NVD 2.0 feeds directly from your browser"
            >
              {isLiveSearching ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Globe className="h-3.5 w-3.5" />
              )}
              <span>{isLiveSearching ? 'Querying...' : 'Search Live'}</span>
            </Button>
          </form>

          <div className="w-36">
            <Select value={radarEcosystem} onValueChange={onChangeRadarEcosystem}>
              <SelectTrigger className="bg-card" aria-label="Filter radar by ecosystem">
                <SelectValue placeholder="Ecosystem" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Ecosystems</SelectItem>
                {ALL_ECOSYSTEMS.map((eco) => (
                  <SelectItem key={eco} value={eco}>
                    {eco}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          <div className="w-36">
            <Select value={radarSeverity} onValueChange={onChangeRadarSeverity}>
              <SelectTrigger className="bg-card" aria-label="Filter radar by severity">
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

          <div className="w-36">
            <Select
              value={freshnessWindow}
              onValueChange={(v) => setFreshnessWindow(v as 'ALL' | '24H' | '7D')}
            >
              <SelectTrigger className="bg-card" aria-label="Filter radar by freshness">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">All Time</SelectItem>
                <SelectItem value="24H">Last 24 Hours ({last24hCount})</SelectItem>
                <SelectItem value="7D">Last 7 Days</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <Button
            type="button"
            variant={radarKevOnly ? 'destructive' : 'outline'}
            size="sm"
            aria-pressed={radarKevOnly}
            onClick={onToggleRadarKevOnly}
            className="whitespace-nowrap shrink-0"
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>CISA KEV Only</span>
          </Button>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-muted-foreground">Quick Live Lookup:</span>
            {QUICK_GLOBAL_QUERIES.map((kw) => (
              <button
                key={kw}
                type="button"
                disabled={isLiveSearching}
                onClick={() => {
                  onChangeRadarSearch(kw);
                  onRunLiveGlobalSearch(kw, 'ALL');
                }}
                className="rounded border border-border bg-card px-2 py-0.5 font-mono text-[11px] text-muted-foreground hover:text-foreground hover:border-blue-400/70 transition-colors cursor-pointer"
              >
                {kw}
              </button>
            ))}
          </div>
          {!liveSearchResult && (
            <span className="text-muted-foreground font-mono tabular-nums">
              {radarStatuses.find((s) => s.source === 'NVD' && s.state === 'live')?.detail ||
                radarStatuses.find((s) => s.source === 'GHSA' && s.state === 'live')?.detail ||
                radarStatuses.find((s) => s.source === 'OSV')?.detail ||
                ''}
            </span>
          )}
        </div>

        {liveSearchResult && (
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-blue-200 dark:border-blue-500/35 bg-blue-50/70 dark:bg-blue-950/25 px-3 py-2 text-xs text-blue-900 dark:text-blue-200">
            <span>{liveSearchResult.summary}</span>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-6 px-2 text-xs text-blue-800 dark:text-blue-200"
              onClick={() => {
                onChangeRadarSearch('');
                onClearLiveSearch();
              }}
            >
              <X className="h-3 w-3" />
              <span>Clear live search</span>
            </Button>
          </div>
        )}
      </div>

      <div className="rounded-lg border border-border bg-card overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[860px] text-left border-collapse">
            <thead>
              <tr className="border-b border-border bg-muted/50 text-[11px] font-semibold tracking-wide text-muted-foreground">
                <th className="py-2.5 px-4 whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSort('cvss')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>Severity &amp; CVSS</span>
                    {renderSortIcon('cvss')}
                  </button>
                </th>
                <th className="py-2.5 px-4 whitespace-nowrap">CVE &amp; Package</th>
                <th className="py-2.5 px-4 whitespace-nowrap">Ecosystem</th>
                <th className="py-2.5 px-4 whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSort('epss')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>EPSS &amp; KEV</span>
                    {renderSortIcon('epss')}
                  </button>
                </th>
                <th className="py-2.5 px-4 whitespace-nowrap">Fixed Version</th>
                <th className="py-2.5 px-4 whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSort('published')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>First Found / Published</span>
                    {renderSortIcon('published')}
                  </button>
                </th>
                <th className="py-2.5 px-4 whitespace-nowrap">
                  <button
                    type="button"
                    onClick={() => toggleSort('modified')}
                    className="inline-flex items-center gap-1 hover:text-foreground cursor-pointer"
                  >
                    <span>Source &amp; Updated</span>
                    {renderSortIcon('modified')}
                  </button>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border text-xs">
              {sortedRadar.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-10 px-4 text-center text-muted-foreground">
                    No global radar advisories match the selected Tech Stack Profile or filters.
                  </td>
                </tr>
              ) : (
                pagedRadar.map((item) => {
                  const inRepoCve = repoCveSet.has(item.cveId.toUpperCase());
                  const pkgLower = item.packageName.toLowerCase();
                  const pkgArtifact = pkgLower.includes(':') ? pkgLower.split(':')[1] : pkgLower;
                  const inRepoPkg =
                    !inRepoCve &&
                    (repoPackageSet.has(pkgLower) ||
                      (Boolean(pkgArtifact) && repoPackageSet.has(pkgArtifact)));
                  return (
                    <tr
                      key={item.id}
                      tabIndex={0}
                      onClick={() => onSelectDetail(item)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          onSelectDetail(item);
                        }
                      }}
                      aria-label={`Inspect radar advisory ${item.cveId} for ${item.packageName}`}
                      className="hover:bg-muted/40 focus-visible:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring transition-colors cursor-pointer"
                    >
                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                        <span className={cn('font-semibold', SEVERITY_TEXT[item.severity])}>
                          {item.severity}
                        </span>
                        <span className="text-muted-foreground mx-1.5" aria-hidden="true">
                          ·
                        </span>
                        <span className="text-foreground">{item.cvssScore.toFixed(1)}</span>
                      </td>

                      <td className="py-3 px-4 align-top">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono font-semibold text-foreground">
                            {item.cveId}
                          </span>
                          <span className="font-mono text-muted-foreground">
                            {item.packageName}
                          </span>
                          {inRepoCve && (
                            <span className="text-[11px] font-semibold text-rose-700 dark:text-rose-400">
                              · Impacted in Your Repo
                            </span>
                          )}
                          {inRepoPkg && (
                            <span className="text-[11px] font-semibold text-amber-700 dark:text-amber-400">
                              · Package in Your Repo
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-[11px] text-muted-foreground line-clamp-1">
                          {item.title}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-foreground">
                        {item.ecosystem}
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                        <div className="text-amber-700 dark:text-amber-400 font-medium">
                          {(item.epssScore * 100).toFixed(1)}%
                        </div>
                        {item.kevEntry && (
                          <div className="text-[11px] font-semibold text-rose-700 dark:text-rose-400">
                            KEV · Due {item.kevEntry.dueDate}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-emerald-700 dark:text-emerald-400">
                        {item.fixedVersion || 'See advisory'}
                      </td>

                      <td
                        className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums"
                        title={`First published: ${item.publishedAt || item.modifiedAt}`}
                      >
                        <div className="text-foreground font-medium">
                          {(item.publishedAt || item.modifiedAt).slice(0, 10)}
                        </div>
                        <div
                          className={cn(
                            'text-[11px]',
                            Date.now() - (Date.parse(item.publishedAt || item.modifiedAt) || 0) <
                              24 * 3600 * 1000
                              ? 'text-emerald-700 dark:text-emerald-400 font-medium'
                              : 'text-muted-foreground'
                          )}
                        >
                          {formatRelativeAge(item.publishedAt || item.modifiedAt)}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <div className="font-mono text-[11px] text-foreground">{item.source}</div>
                        <div
                          className="font-mono text-[11px] text-muted-foreground tabular-nums"
                          title={`Last updated: ${item.modifiedAt || item.publishedAt}`}
                        >
                          <span
                            className={cn(
                              Date.now() - (Date.parse(item.modifiedAt || item.publishedAt) || 0) <
                                24 * 3600 * 1000 && 'text-emerald-700 dark:text-emerald-400 font-medium'
                            )}
                          >
                            {formatRelativeAge(item.modifiedAt || item.publishedAt)}
                          </span>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <TablePagination
          totalItems={sortedRadar.length}
          page={safePage}
          pageSize={pageSize}
          itemLabel="advisories"
          onPageChange={setPage}
          onPageSizeChange={(nextSize) => {
            setPageSize(nextSize);
            setPage(1);
          }}
        />
      </div>

      <Dialog open={profileDialogOpen} onOpenChange={setProfileDialogOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Save Custom Tech Stack Profile</DialogTitle>
            <DialogDescription>
              Saved locally in your browser IndexedDB to filter Global Threat Radar feeds to your
              team&apos;s exact ecosystems.
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div className="space-y-1">
              <label htmlFor="profile-name-input" className="text-xs font-medium text-foreground">
                Profile Name
              </label>
              <Input
                id="profile-name-input"
                value={newProfileName}
                onChange={(e) => setNewProfileName(e.target.value)}
                placeholder="e.g. Payments Java + React"
              />
            </div>
            <div className="space-y-1">
              <label htmlFor="profile-desc-input" className="text-xs font-medium text-foreground">
                Description (optional)
              </label>
              <Input
                id="profile-desc-input"
                value={newProfileDesc}
                onChange={(e) => setNewProfileDesc(e.target.value)}
                placeholder="e.g. Core checkout microservices and web storefront"
              />
            </div>
            <div className="space-y-2">
              <span className="text-xs font-medium text-foreground block">Ecosystems</span>
              <div className="flex flex-wrap gap-2">
                {ALL_ECOSYSTEMS.map((eco) => {
                  const selected = newProfileEcosystems.includes(eco);
                  return (
                    <button
                      key={eco}
                      type="button"
                      aria-pressed={selected}
                      onClick={() =>
                        setNewProfileEcosystems((prev) =>
                          prev.includes(eco) ? prev.filter((x) => x !== eco) : [...prev, eco]
                        )
                      }
                      className={cn(
                        'rounded-md border px-2.5 py-1 text-xs font-mono transition-colors cursor-pointer',
                        selected
                          ? 'border-blue-600 dark:border-blue-400 bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 font-medium'
                          : 'border-border bg-background text-muted-foreground hover:text-foreground'
                      )}
                    >
                      {eco}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => setProfileDialogOpen(false)}>
              Cancel
            </Button>
            <Button
              type="button"
              onClick={handleSaveProfile}
              disabled={!newProfileName.trim() || newProfileEcosystems.length === 0}
            >
              Save Profile
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
});
