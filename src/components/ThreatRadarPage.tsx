import { useEffect, useMemo, useState } from 'react';
import { FileSpreadsheet, Radar } from 'lucide-react';
import { Button } from '@/src/components/ui/button';
import {
  ALL_ECOSYSTEMS,
  GlobalThreatRadarPanel,
} from '@/src/components/workbench/GlobalThreatRadarPanel';
import { exportRadarToCsv } from '@/src/lib/exporters';
import type { LiveGlobalSearchResult, SourceFetchStatus } from '@/src/lib/threat-radar';
import type {
  CorrelatedFinding,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  RadarVulnerability,
  RefreshIntervalMinutes,
  TechStackProfile,
} from '@/src/types/vulnlens';

interface ThreatRadarPageProps {
  readonly radarItems: RadarVulnerability[];
  readonly findings: CorrelatedFinding[];
  readonly packages: ParsedPackage[];
  readonly intelligenceSource: IntelligenceSource;
  readonly networkMode: NetworkMode;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly countdownSeconds: number;
  readonly profiles: TechStackProfile[];
  readonly activeProfileId: string;
  readonly isRadarSyncing: boolean;
  readonly radarLastSyncedAt: string | null;
  readonly radarStatuses: SourceFetchStatus[];
  readonly liveSearchResult: LiveGlobalSearchResult | null;
  readonly isLiveSearching: boolean;
  readonly initialSearchQuery?: string;
  readonly onChangeIntelligenceSource: (source: IntelligenceSource) => void;
  readonly onChangeRefreshInterval: (mins: RefreshIntervalMinutes) => void;
  readonly onRefreshRadarNow: () => void;
  readonly onRunLiveGlobalSearch: (
    query: string,
    ecosystem?: 'ALL' | RadarVulnerability['ecosystem']
  ) => void;
  readonly onClearLiveSearch: () => void;
  readonly onSelectProfile: (id: string) => void;
  readonly onCreateProfile: (profile: TechStackProfile) => void;
  readonly onDeleteProfile: (id: string) => void;
  readonly onSelectDetail: (item: CorrelatedFinding | RadarVulnerability) => void;
}

export function ThreatRadarPage({
  radarItems,
  findings,
  packages,
  intelligenceSource,
  networkMode,
  refreshIntervalMinutes,
  countdownSeconds,
  profiles,
  activeProfileId,
  isRadarSyncing,
  radarLastSyncedAt,
  radarStatuses,
  liveSearchResult,
  isLiveSearching,
  initialSearchQuery,
  onChangeIntelligenceSource,
  onChangeRefreshInterval,
  onRefreshRadarNow,
  onRunLiveGlobalSearch,
  onClearLiveSearch,
  onSelectProfile,
  onCreateProfile,
  onDeleteProfile,
  onSelectDetail,
}: ThreatRadarPageProps) {
  const [radarSearch, setRadarSearch] = useState(initialSearchQuery || '');
  const [radarSeverity, setRadarSeverity] = useState('ALL');
  const [radarEcosystem, setRadarEcosystem] = useState('ALL');
  const [radarKevOnly, setRadarKevOnly] = useState(false);

  useEffect(() => {
    if (initialSearchQuery) {
      setRadarSearch(initialSearchQuery);
    }
  }, [initialSearchQuery]);

  useEffect(() => {
    setRadarEcosystem('ALL');
  }, [activeProfileId]);

  const activeProfile = useMemo(
    () => profiles.find((p) => p.id === activeProfileId) || profiles[0],
    [profiles, activeProfileId]
  );

  const repoCveSet = useMemo(
    () => new Set(findings.map((f) => f.cveId.toUpperCase())),
    [findings]
  );

  const repoPackageSet = useMemo(() => {
    const names = new Set<string>();
    for (const p of packages) {
      const lower = p.name.toLowerCase();
      names.add(lower);
      if (lower.includes(':')) {
        const artifact = lower.split(':')[1];
        if (artifact) names.add(artifact);
      }
    }
    return names;
  }, [packages]);

  const filteredRadar = useMemo(() => {
    const baseItems = liveSearchResult ? liveSearchResult.items : radarItems;
    const q = liveSearchResult ? '' : radarSearch.trim().toLowerCase();
    const allowedEco = new Set(activeProfile?.ecosystems || ALL_ECOSYSTEMS);
    return baseItems.filter((item) => {
      if (!liveSearchResult && activeProfile && !allowedEco.has(item.ecosystem)) return false;
      if (radarEcosystem !== 'ALL' && item.ecosystem !== radarEcosystem) return false;
      if (radarSeverity !== 'ALL' && item.severity !== radarSeverity) return false;
      if (radarKevOnly && !item.kevEntry) return false;
      if (!q) return true;
      return [
        item.cveId,
        item.advisoryId,
        item.packageName,
        item.title,
        item.ecosystem,
        item.owaspCategory,
        item.source,
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [
    liveSearchResult,
    radarItems,
    activeProfile,
    radarEcosystem,
    radarSeverity,
    radarKevOnly,
    radarSearch,
  ]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Radar className="h-5 w-5 text-primary shrink-0" />
            <h1 className="text-2xl font-semibold tracking-[-0.025em] text-foreground">
              Global Threat Radar
            </h1>
          </div>
          <p className="text-[13px] text-muted-foreground">
            Live advisories from GitHub Security Advisories, NIST NVD, OSV, and CISA KEV —
            cross-checked automatically against your uploaded repository.
          </p>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={filteredRadar.length === 0}
          onClick={() =>
            exportRadarToCsv(
              filteredRadar,
              repoCveSet,
              repoPackageSet,
              liveSearchResult ? `live-search-${liveSearchResult.query}` : 'global-radar'
            )
          }
          className="self-start sm:self-auto shrink-0"
        >
          <FileSpreadsheet className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
          <span>Export Radar (.csv)</span>
        </Button>
      </div>

      <GlobalThreatRadarPanel
        filteredRadar={filteredRadar}
        repoCveSet={repoCveSet}
        repoPackageSet={repoPackageSet}
        intelligenceSource={intelligenceSource}
        networkMode={networkMode}
        refreshIntervalMinutes={refreshIntervalMinutes}
        countdownSeconds={countdownSeconds}
        profiles={profiles}
        activeProfileId={activeProfileId}
        isRadarSyncing={isRadarSyncing}
        radarLastSyncedAt={radarLastSyncedAt}
        radarStatuses={radarStatuses}
        liveSearchResult={liveSearchResult}
        isLiveSearching={isLiveSearching}
        radarSearch={radarSearch}
        radarEcosystem={radarEcosystem}
        radarSeverity={radarSeverity}
        radarKevOnly={radarKevOnly}
        onChangeRadarSearch={setRadarSearch}
        onChangeRadarEcosystem={setRadarEcosystem}
        onChangeRadarSeverity={setRadarSeverity}
        onToggleRadarKevOnly={() => setRadarKevOnly((p) => !p)}
        onChangeIntelligenceSource={onChangeIntelligenceSource}
        onChangeRefreshInterval={onChangeRefreshInterval}
        onRefreshRadarNow={onRefreshRadarNow}
        onRunLiveGlobalSearch={onRunLiveGlobalSearch}
        onClearLiveSearch={onClearLiveSearch}
        onSelectProfile={onSelectProfile}
        onCreateProfile={onCreateProfile}
        onDeleteProfile={onDeleteProfile}
        onSelectDetail={onSelectDetail}
      />
    </div>
  );
}
