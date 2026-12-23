import { type MutableRefObject, useCallback, useEffect, useRef, useState } from 'react';
import { buildBundledRadarSnapshot } from '@/src/data/radar-snapshot';
import {
  type LiveGlobalSearchResult,
  searchGlobalThreatsLive,
  type SourceFetchStatus,
  syncGlobalThreatRadar,
} from '@/src/lib/threat-radar';
import type {
  CisaKevCatalog,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  RadarVulnerability,
  RefreshIntervalMinutes,
  TechStackProfile,
} from '@/src/types/vulnlens';

interface ThreatRadarInputs {
  readonly hydrated: boolean;
  readonly networkMode: NetworkMode;
  readonly intelligenceSource: IntelligenceSource;
  readonly refreshIntervalMinutes: RefreshIntervalMinutes;
  readonly activeProfile: TechStackProfile;
  readonly customKevCatalog: CisaKevCatalog | null;
  /** Latest repository packages, read at sync time (not a dependency of the feed callback). */
  readonly packagesRef: MutableRefObject<ParsedPackage[]>;
}

/**
 * Threat Radar feed, live global search and the auto-refresh timer. Stale responses are
 * dropped with per-request generation counters.
 */
export function useThreatRadar({
  hydrated,
  networkMode,
  intelligenceSource,
  refreshIntervalMinutes,
  activeProfile,
  customKevCatalog,
  packagesRef,
}: ThreatRadarInputs) {
  const [nextRefreshAt, setNextRefreshAt] = useState<number | null>(null);
  const [radarItems, setRadarItems] = useState<RadarVulnerability[]>(() =>
    buildBundledRadarSnapshot()
  );
  const [radarStatuses, setRadarStatuses] = useState<SourceFetchStatus[]>([]);
  const [radarLastSyncedAt, setRadarLastSyncedAt] = useState<string | null>(null);
  const [isRadarSyncing, setIsRadarSyncing] = useState(false);
  const [liveSearchResult, setLiveSearchResult] = useState<LiveGlobalSearchResult | null>(null);
  const [isLiveSearching, setIsLiveSearching] = useState(false);

  const radarGenRef = useRef(0);
  const searchGenRef = useRef(0);

  /** Applies a completed radar sync (used by startup hydration). */
  const applyRadarSyncResult = useCallback(
    (res: { items: RadarVulnerability[]; syncedAt: string; statuses: SourceFetchStatus[] }) => {
      setRadarItems(res.items);
      setRadarLastSyncedAt(res.syncedAt);
      setRadarStatuses(res.statuses);
    },
    []
  );

  const refreshRadarFeed = useCallback(
    async (opts?: {
      source?: IntelligenceSource;
      mode?: NetworkMode;
      profile?: TechStackProfile;
      kev?: CisaKevCatalog | null;
    }) => {
      const targetMode = opts?.mode ?? networkMode;
      const targetSource = opts?.source ?? intelligenceSource;
      const targetProfile = opts?.profile ?? activeProfile;
      const targetKev = opts?.kev !== undefined ? opts.kev : customKevCatalog;

      const reqId = ++radarGenRef.current;
      setIsRadarSyncing(true);
      try {
        const result = await syncGlobalThreatRadar({
          source: targetSource,
          networkMode: targetMode,
          ecosystems: targetProfile?.ecosystems || ['Maven', 'npm', 'PyPI'],
          repoPackages: packagesRef.current,
          customKevCatalog: targetKev,
        });
        if (reqId !== radarGenRef.current) return;
        setRadarItems(result.items);
        setRadarLastSyncedAt(result.syncedAt);
        setRadarStatuses(result.statuses);
      } finally {
        if (reqId === radarGenRef.current) {
          setIsRadarSyncing(false);
        }
      }
    },
    [activeProfile, customKevCatalog, intelligenceSource, networkMode, packagesRef]
  );

  const handleRunLiveGlobalSearch = useCallback(
    async (query: string, ecosystem?: 'ALL' | RadarVulnerability['ecosystem']) => {
      const trimmed = query.trim();
      const reqId = ++searchGenRef.current;
      if (!trimmed) {
        setLiveSearchResult(null);
        setIsLiveSearching(false);
        return;
      }
      setIsLiveSearching(true);
      try {
        const res = await searchGlobalThreatsLive({
          query: trimmed,
          ecosystem: ecosystem || 'ALL',
          networkMode,
          customKevCatalog,
        });
        if (reqId !== searchGenRef.current) return;
        setLiveSearchResult(res);
      } finally {
        if (reqId === searchGenRef.current) {
          setIsLiveSearching(false);
        }
      }
    },
    [customKevCatalog, networkMode]
  );

  const handleClearLiveSearch = useCallback(() => {
    setLiveSearchResult(null);
  }, []);

  // Configurable Auto-Refresh Engine (fires only on the refresh interval; display countdown ticks in a leaf span)
  useEffect(() => {
    if (!hydrated || networkMode === 'AIR_GAPPED' || refreshIntervalMinutes === 0) {
      setNextRefreshAt(null);
      return;
    }

    const intervalMs = refreshIntervalMinutes * 60_000;
    setNextRefreshAt(Date.now() + intervalMs);

    const timer = window.setInterval(() => {
      setNextRefreshAt(Date.now() + intervalMs);
      void refreshRadarFeed();
    }, intervalMs);

    return () => window.clearInterval(timer);
  }, [hydrated, networkMode, refreshIntervalMinutes, refreshRadarFeed]);

  return {
    nextRefreshAt,
    setNextRefreshAt,
    radarItems,
    radarStatuses,
    radarLastSyncedAt,
    isRadarSyncing,
    liveSearchResult,
    isLiveSearching,
    applyRadarSyncResult,
    refreshRadarFeed,
    handleRunLiveGlobalSearch,
    handleClearLiveSearch,
  };
}
