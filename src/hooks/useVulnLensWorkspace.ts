import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { hydrateFindingsWithLiveEpss } from '@/src/lib/epss-client';
import { flushSync } from 'react-dom';
import {
  buildBundledRadarSnapshot,
  DEFAULT_TECH_STACK_PROFILES,
} from '@/src/data/radar-snapshot';
import { SAMPLE_ENTERPRISE_FILES } from '@/src/data/sample-sandbox';
import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { type ParsedDocumentBundle, parseSingleDocument } from '@/src/lib/document-service';
import { exportWorkspaceSnapshot } from '@/src/lib/exporters';
import { clearGitHubScanCache, scanPublicGitHubRepo } from '@/src/lib/github-scanner';
import {
  broadcastWorkspaceSync,
  getStorageHeadroom,
  isQuotaExceededError,
  loadWorkspaceFromDb,
  loadWorkspaceRecordFromDb,
  requestPersistentStorage,
  saveTriageNoteToDb,
  saveTriageNotesBatchToDb,
  saveWorkspaceToDb,
  subscribeWorkspaceSync,
  wipeAllLocalStorage,
  WORKSPACE_SCHEMA_VERSION,
  WorkspaceConflictError,
} from '@/src/lib/indexeddb';
import {
  installFetchAirGapGuard,
  setNetworkModeGuard,
  subscribeNetworkAudit,
} from '@/src/lib/network-guard';
import { matchBundledAdvisories, packageKey, queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import { parseCisaKevJson } from '@/src/lib/parsers';
import { DEFAULT_POLICY, parsePolicyConfig } from '@/src/lib/policy-engine';
import { generateSafeId, sanitizeErrorMessage, sanitizeImportedWorkspace } from '@/src/lib/sanitize';
import {
  type LiveGlobalSearchResult,
  searchGlobalThreatsLive,
  type SourceFetchStatus,
  syncGlobalThreatRadar,
} from '@/src/lib/threat-radar';
import { initRustWasmEngine } from '@/src/lib/wasm-bridge';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  CorrelatedFinding,
  IngestedDocument,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  PolicyConfig,
  RadarVulnerability,
  RefreshIntervalMinutes,
  ServiceNowVitRecord,
  SourceFileType,
  TechStackProfile,
  ThemeMode,
  TriageNote,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

export type ActiveScreen = 'home' | 'repo' | 'radar' | 'advisor' | 'fixes' | 'settings';

export interface BannerMessage {
  readonly tone: 'info' | 'warning' | 'success';
  readonly text: string;
}

/** Sticky, non-dismissable notice shown while local saving is failing or paused. */
export interface PersistenceIssue {
  readonly kind: 'save-failed' | 'quota' | 'paused';
  readonly text: string;
}

/** Fraction of the origin storage quota at which we warn once per session. */
const STORAGE_WARN_FRACTION = 0.9;

function isExpectedCancellation(reason: unknown): boolean {
  const name = (reason as { name?: unknown } | null)?.name;
  return name === 'AbortError' || name === 'AirGapBlockedError';
}

export function useVulnLensWorkspace() {
  const [activeScreen, setActiveScreen] = useState<ActiveScreen>('home');
  const [userRole, setUserRole] = useState<UserRole>('dev');
  const [themeMode, setThemeMode] = useState<ThemeMode>('light');
  const [alertCvssThreshold, setAlertCvssThreshold] = useState<number>(8.0);
  const [policyConfig, setPolicyConfig] = useState<PolicyConfig>(DEFAULT_POLICY);
  const [browserNotificationsEnabled, setBrowserNotificationsEnabled] = useState<boolean>(false);

  const [networkMode, setNetworkMode] = useState<NetworkMode>('LIVE_OSV');
  const [intelligenceSource, setIntelligenceSource] = useState<IntelligenceSource>('UNIFIED');
  const [refreshIntervalMinutes, setRefreshIntervalMinutes] = useState<RefreshIntervalMinutes>(5);
  const [nextRefreshAt, setNextRefreshAt] = useState<number | null>(null);

  const [customProfiles, setCustomProfiles] = useState<TechStackProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string>('profile-all');

  const [radarItems, setRadarItems] = useState<RadarVulnerability[]>(() =>
    buildBundledRadarSnapshot()
  );
  const [radarStatuses, setRadarStatuses] = useState<SourceFetchStatus[]>([]);
  const [radarLastSyncedAt, setRadarLastSyncedAt] = useState<string | null>(null);
  const [isRadarSyncing, setIsRadarSyncing] = useState(false);
  const [liveSearchResult, setLiveSearchResult] = useState<LiveGlobalSearchResult | null>(null);
  const [isLiveSearching, setIsLiveSearching] = useState(false);

  const [documents, setDocuments] = useState<IngestedDocument[]>([]);
  const [packages, setPackages] = useState<ParsedPackage[]>([]);
  const [vitRecords, setVitRecords] = useState<ServiceNowVitRecord[]>([]);
  const [artifactRecords, setArtifactRecords] = useState<ArtifactScanRecord[]>([]);
  const [findings, setFindings] = useState<CorrelatedFinding[]>([]);
  const [triageNotes, setTriageNotes] = useState<Record<string, TriageNote>>({});
  const [customKevCatalog, setCustomKevCatalog] = useState<CisaKevCatalog | null>(null);

  const [isScanning, setIsScanning] = useState(false);
  const [scanStatusText, setScanStatusText] = useState('');
  const [bannerMessage, setBannerMessage] = useState<BannerMessage | null>(null);
  const [blockedAuditCount, setBlockedAuditCount] = useState(0);
  const [hydrated, setHydrated] = useState(false);
  const [persistenceIssue, setPersistenceIssue] = useState<PersistenceIssue | null>(null);

  // Concurrency guards & parse memoization (prevents stale-write races & redundant re-parsing)
  const correlationGenRef = useRef(0);
  const correlationAbortRef = useRef<AbortController | null>(null);
  const githubAbortRef = useRef<AbortController | null>(null);
  const radarGenRef = useRef(0);
  const searchGenRef = useRef(0);
  const packagesRef = useRef<ParsedPackage[]>(packages);
  packagesRef.current = packages;
  const parsedBundleCacheRef = useRef<Map<string, ParsedDocumentBundle>>(new Map());
  const tabIdRef = useRef<string>(generateSafeId('tab'));
  const workspaceRevisionRef = useRef<number>(0);
  const skipNextSaveRef = useRef<boolean>(false);
  // Set when stored data could not be read or was written by a newer version: all writes from
  // this tab are paused so that data is never overwritten with an empty / downgraded workspace.
  const persistenceBlockedRef = useRef<boolean>(false);
  const saveErrorActiveRef = useRef<boolean>(false);
  const persistRequestedRef = useRef<boolean>(false);
  const storageWarnedRef = useRef<boolean>(false);

  const reportStorageError = useCallback((err: unknown) => {
    const quota = isQuotaExceededError(err);
    saveErrorActiveRef.current = true;
    setPersistenceIssue({
      kind: quota ? 'quota' : 'save-failed',
      text: quota
        ? 'Browser storage is full — your latest changes are NOT saved locally. Export the workspace (.json) now, then remove large documents or wipe caches in Settings.'
        : `Local save failed — your latest changes are NOT saved (${sanitizeErrorMessage(
            err instanceof Error ? err.message : undefined
          )}). Export the workspace (.json) to keep a copy.`,
    });
  }, []);

  const handleSaveSucceeded = useCallback((hasDocuments: boolean) => {
    if (saveErrorActiveRef.current) {
      saveErrorActiveRef.current = false;
      setPersistenceIssue(null);
      setBannerMessage({ tone: 'success', text: 'Local saving has recovered — workspace saved.' });
    }
    if (hasDocuments && !persistRequestedRef.current) {
      persistRequestedRef.current = true;
      void requestPersistentStorage();
    }
    if (!storageWarnedRef.current) {
      void getStorageHeadroom().then((headroom) => {
        if (
          storageWarnedRef.current ||
          headroom?.usedFraction == null ||
          headroom.usedFraction < STORAGE_WARN_FRACTION
        ) {
          return;
        }
        storageWarnedRef.current = true;
        setBannerMessage({
          tone: 'warning',
          text: `Browser storage for VulnLens is ${Math.round(headroom.usedFraction * 100)}% full. Export your workspace and remove unused documents to avoid failed saves.`,
        });
      });
    }
  }, []);

  const allProfiles = useMemo(
    () => [...DEFAULT_TECH_STACK_PROFILES, ...customProfiles],
    [customProfiles]
  );

  const activeProfile = useMemo(
    () => allProfiles.find((p) => p.id === activeProfileId) || allProfiles[0],
    [allProfiles, activeProfileId]
  );

  // Keep <html> .dark class in sync on hydration/imports
  useEffect(() => {
    document.documentElement.classList.toggle('dark', themeMode === 'dark');
  }, [themeMode]);

  // Atomic, flicker-free Light/Dark theme switch using GPU View Transitions when available
  const handleToggleTheme = useCallback(() => {
    const next: ThemeMode = themeMode === 'light' ? 'dark' : 'light';
    const root = document.documentElement;
    const prefersReduced =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const doc = document as Document & {
      startViewTransition?: (updateCallback: () => void) => { finished: Promise<void> };
    };

    const applyAtomicSwap = () => {
      root.classList.add('theme-switching');
      root.classList.toggle('dark', next === 'dark');
      flushSync(() => {
        setThemeMode(next);
      });
      // Force synchronous style flush so every element is at its exact final color
      void window.getComputedStyle(root).backgroundColor;
    };

    if (!prefersReduced && typeof doc.startViewTransition === 'function') {
      try {
        const vt = doc.startViewTransition(applyAtomicSwap);
        void vt.finished.finally(() => {
          root.classList.remove('theme-switching');
        });
        return;
      } catch {
        // Fall through to atomic single-frame swap if View Transition is unavailable
      }
    }

    applyAtomicSwap();
    window.requestAnimationFrame(() => {
      root.classList.remove('theme-switching');
    });
  }, [themeMode]);

  const maybeSendBrowserNotification = useCallback(
    (correlated: CorrelatedFinding[], threshold: number, enabled: boolean) => {
      if (!enabled || typeof window === 'undefined' || !('Notification' in window)) return;
      if (Notification.permission !== 'granted') return;
      const highRisk = correlated.filter((f) => f.cvssScore >= threshold || Boolean(f.kevEntry));
      if (highRisk.length === 0) return;
      const top = [...highRisk].sort((a, b) => b.cvssScore - a.cvssScore)[0];
      try {
        new Notification(
          `VulnLens Alert: ${highRisk.length} finding(s) >= CVSS ${threshold.toFixed(1)}`,
          {
            body: `Top risk: ${top.cveId} (${top.cvssScore.toFixed(1)}) in ${top.packageName}. Open Overview & Alerts to export the summary report.`,
          }
        );
      } catch {
        // Ignore browser notification restrictions in embedded iframes
      }
    },
    []
  );

  const handleToggleBrowserNotifications = useCallback(async () => {
    if (browserNotificationsEnabled) {
      setBrowserNotificationsEnabled(false);
      setBannerMessage({ tone: 'info', text: 'Local browser desktop alerts turned off.' });
      return;
    }

    if (typeof window === 'undefined' || !('Notification' in window)) {
      setBannerMessage({
        tone: 'warning',
        text: 'This browser context does not support desktop notifications. Use Summary Report (.md) or Email Draft instead.',
      });
      return;
    }

    if (Notification.permission === 'granted') {
      setBrowserNotificationsEnabled(true);
      setBannerMessage({
        tone: 'success',
        text: `Local browser alerts enabled for CVSS >= ${alertCvssThreshold.toFixed(1)} findings.`,
      });
      return;
    }

    if (Notification.permission === 'denied') {
      setBannerMessage({
        tone: 'warning',
        text: 'Browser notifications are blocked in site settings. Use Email Draft or Summary Report (.md).',
      });
      return;
    }

    try {
      const perm = await Notification.requestPermission();
      if (perm === 'granted') {
        setBrowserNotificationsEnabled(true);
        setBannerMessage({
          tone: 'success',
          text: `Local browser alerts enabled for CVSS >= ${alertCvssThreshold.toFixed(1)} findings.`,
        });
      } else {
        setBannerMessage({
          tone: 'info',
          text: 'Browser notification permission was not granted. Summary Report & Email Draft remain ready.',
        });
      }
    } catch {
      setBannerMessage({
        tone: 'warning',
        text: 'Browser notifications are unavailable in this embedded preview frame. Use Summary Report (.md) or Email Draft.',
      });
    }
  }, [alertCvssThreshold, browserNotificationsEnabled]);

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
    [activeProfile, customKevCatalog, intelligenceSource, networkMode]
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

  const runCorrelation = useCallback(
    async (params: {
      pkgs: ParsedPackage[];
      vits: ServiceNowVitRecord[];
      arts: ArtifactScanRecord[];
      mode: NetworkMode;
      kev: CisaKevCatalog | null;
      silentBanner?: boolean;
    }) => {
      correlationAbortRef.current?.abort();
      const controller = new AbortController();
      correlationAbortRef.current = controller;
      const reqId = ++correlationGenRef.current;

      setIsScanning(true);
      setScanStatusText(
        params.mode === 'LIVE_OSV'
          ? 'Loaded local scan — enriching live from OSV.dev...'
          : 'Correlating locally against bundled OSV & CISA KEV snapshots...'
      );
      try {
        // Phase 1 (Instant < 20ms): Render local bundled OSV + VIT + Xray + Dockerfile correlation immediately
        // so the user never stares at an empty screen waiting for network requests.
        const instantMap = new Map<string, ReturnType<typeof matchBundledAdvisories>>();
        for (const pkg of params.pkgs) {
          if (pkg.ecosystem === 'Docker') continue;
          const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
          if (!instantMap.has(key)) {
            const matched = matchBundledAdvisories(pkg);
            if (matched.length > 0) instantMap.set(key, matched);
          }
        }
        const instantCorrelated = correlateWorkspaceFindings({
          packages: params.pkgs,
          advisoriesByPackageKey: instantMap,
          vitRecords: params.vits,
          artifactRecords: params.arts,
          kevCatalog: params.kev,
        });
        setFindings(instantCorrelated);

        // Phase 2: In Air-Gapped mode we are already done; in LIVE_OSV mode enrich with live OSV.dev results.
        if (params.mode === 'AIR_GAPPED' || params.pkgs.length === 0) {
          maybeSendBrowserNotification(
            instantCorrelated,
            alertCvssThreshold,
            browserNotificationsEnabled
          );
          return;
        }

        const osvResult = await queryVulnerabilitiesForPackages(
          params.pkgs,
          params.mode,
          (msg) => {
            if (reqId === correlationGenRef.current) setScanStatusText(msg);
          },
          controller.signal
        );
        if (reqId !== correlationGenRef.current || controller.signal.aborted) return;

        const baseCorrelated = correlateWorkspaceFindings({
          packages: params.pkgs,
          advisoriesByPackageKey: osvResult.advisoriesByPackageKey,
          vitRecords: params.vits,
          artifactRecords: params.arts,
          kevCatalog: params.kev,
        });
        setFindings(baseCorrelated);
        // Phase 3: hydrate real FIRST.org EPSS probabilities (provenance-tagged; no-op in Air-Gap).
        let correlated = baseCorrelated;
        try {
          correlated = (
            await hydrateFindingsWithLiveEpss(baseCorrelated, params.mode, controller.signal)
          ).findings;
        } catch {
          correlated = baseCorrelated;
        }
        if (reqId !== correlationGenRef.current || controller.signal.aborted) return;
        setFindings(correlated);
        maybeSendBrowserNotification(correlated, alertCvssThreshold, browserNotificationsEnabled);

        if (osvResult.errorMessage) {
          setBannerMessage({ tone: 'warning', text: osvResult.errorMessage });
        } else if (!params.silentBanner && params.mode === 'LIVE_OSV') {
          setBannerMessage({
            tone: 'success',
            text: `Live OSV scan completed: ${correlated.length} findings (${osvResult.cacheHitsCount} cache hits, ${osvResult.liveQueriesCount} live API calls).`,
          });
        }
      } catch (err) {
        if (reqId !== correlationGenRef.current || controller.signal.aborted) return;
        setBannerMessage({
          tone: 'warning',
          text:
            err instanceof Error
              ? `Scan notice: ${err.message}`
              : 'Live scan encountered an error; showing local bundled results.',
        });
      } finally {
        if (reqId === correlationGenRef.current) {
          setIsScanning(false);
          setScanStatusText('');
        }
      }
    },
    [alertCvssThreshold, browserNotificationsEnabled, maybeSendBrowserNotification]
  );

  /**
   * Replaces this tab's in-memory workspace with a snapshot another tab just saved.
   * Applies settings as well as data: otherwise this tab's next save would silently write its
   * stale settings back (e.g. undo an Air-Gap switch made in the other tab).
   */
  const applySyncedSnapshot = useCallback((latest: WorkspaceSnapshot, fallbackRevision: number) => {
    workspaceRevisionRef.current = latest.revision ?? fallbackRevision;
    skipNextSaveRef.current = true;
    // Any in-flight correlation was computed from the data we are about to replace.
    correlationAbortRef.current?.abort();
    correlationGenRef.current++;
    parsedBundleCacheRef.current.clear();
    if (latest.networkMode === 'AIR_GAPPED') githubAbortRef.current?.abort();
    setNetworkMode(latest.networkMode);
    setNetworkModeGuard(latest.networkMode);
    if (latest.userRole) setUserRole(latest.userRole);
    if (latest.themeMode) setThemeMode(latest.themeMode);
    if (latest.alertCvssThreshold !== undefined) setAlertCvssThreshold(latest.alertCvssThreshold);
    if (latest.browserNotificationsEnabled !== undefined) {
      setBrowserNotificationsEnabled(latest.browserNotificationsEnabled);
    }
    if (latest.intelligenceSource) setIntelligenceSource(latest.intelligenceSource);
    if (latest.refreshIntervalMinutes !== undefined) {
      setRefreshIntervalMinutes(latest.refreshIntervalMinutes);
    }
    setCustomProfiles(latest.customProfiles || []);
    setActiveProfileId(latest.activeProfileId || 'profile-all');
    setPolicyConfig(latest.policyConfig ? parsePolicyConfig(latest.policyConfig) : DEFAULT_POLICY);
    setDocuments(latest.documents || []);
    setPackages(latest.packages || []);
    setVitRecords(latest.vitRecords || []);
    setArtifactRecords(latest.artifactRecords || []);
    setFindings(latest.findings || []);
    setTriageNotes(latest.triageNotes || {});
    setCustomKevCatalog(latest.customKevCatalog || null);
  }, []);

  // Mount lifecycle: Air-Gap guard, Rust/WASM bridge, IndexedDB hydration (with isMounted cleanup)
  useEffect(() => {
    let isMounted = true;
    installFetchAirGapGuard();
    setNetworkModeGuard('LIVE_OSV');
    void initRustWasmEngine();

    const unsub = subscribeNetworkAudit((entries) => {
      if (isMounted) {
        setBlockedAuditCount(entries.filter((e) => e.status === 'BLOCKED_AIRGAP').length);
      }
    });

    const unsubSync = subscribeWorkspaceSync(tabIdRef.current, (event) => {
      if (!isMounted || persistenceBlockedRef.current) return;
      if (event.type === 'WORKSPACE_WIPED') {
        workspaceRevisionRef.current = 0;
        skipNextSaveRef.current = true;
        parsedBundleCacheRef.current.clear();
        setDocuments([]);
        setPackages([]);
        setVitRecords([]);
        setArtifactRecords([]);
        setFindings([]);
        setTriageNotes({});
        setCustomKevCatalog(null);
        setPolicyConfig(DEFAULT_POLICY);
        setBannerMessage({
          tone: 'info',
          text: 'Workspace was wiped in another browser tab.',
        });
        return;
      }
      if (event.revision <= workspaceRevisionRef.current) return;
      void loadWorkspaceFromDb().then((latest) => {
        if (!isMounted || !latest) return;
        applySyncedSnapshot(latest, event.revision);
        setBannerMessage({
          tone: 'info',
          text: 'Synced latest workspace updates from another browser tab.',
        });
      });
    });

    void loadWorkspaceRecordFromDb().then((loadResult) => {
      if (!isMounted) return;
      const saved = loadResult.status === 'ok' ? loadResult.snapshot : null;
      if (loadResult.status === 'too-new') {
        persistenceBlockedRef.current = true;
        setPersistenceIssue({
          kind: 'paused',
          text: `Your saved workspace was written by a newer VulnLens version (v${loadResult.storedVersion}). Saving is paused in this tab so that data is not overwritten — reload to get the latest version.`,
        });
      } else if (loadResult.status === 'error') {
        persistenceBlockedRef.current = true;
        setPersistenceIssue({
          kind: 'paused',
          text: `Your saved workspace could not be read (${sanitizeErrorMessage(loadResult.reason)}). Saving is paused in this tab so stored data is not overwritten — reload to retry, or Export to keep a copy of this session.`,
        });
      }
      const initialMode: NetworkMode = saved?.networkMode || 'LIVE_OSV';
      const initialSource: IntelligenceSource = saved?.intelligenceSource || 'UNIFIED';
      const initialInterval: RefreshIntervalMinutes = saved?.refreshIntervalMinutes ?? 5;
      const initialProfileId = saved?.activeProfileId || 'profile-all';
      const initialCustomProfiles = saved?.customProfiles || [];
      const initialRole: UserRole = saved?.userRole || 'dev';
      const initialTheme: ThemeMode = saved?.themeMode || 'light';
      const initialThreshold: number = saved?.alertCvssThreshold ?? 8.0;
      const initialNotifs: boolean = saved?.browserNotificationsEnabled ?? false;

      setNetworkMode(initialMode);
      setNetworkModeGuard(initialMode);
      setIntelligenceSource(initialSource);
      setRefreshIntervalMinutes(initialInterval);
      setNextRefreshAt(initialMode === 'LIVE_OSV' && initialInterval > 0 ? Date.now() + initialInterval * 60_000 : null);
      setCustomProfiles(initialCustomProfiles);
      setActiveProfileId(initialProfileId);
      setUserRole(initialRole);
      setThemeMode(initialTheme);
      setAlertCvssThreshold(initialThreshold);
      setBrowserNotificationsEnabled(initialNotifs);

      if (saved) {
        workspaceRevisionRef.current = saved.revision ?? 0;
        skipNextSaveRef.current = true;
        if (saved.policyConfig) setPolicyConfig(parsePolicyConfig(saved.policyConfig));
        setDocuments(saved.documents || []);
        setPackages(saved.packages || []);
        setVitRecords(saved.vitRecords || []);
        setArtifactRecords(saved.artifactRecords || []);
        setFindings(saved.findings || []);
        setTriageNotes(saved.triageNotes || {});
        setCustomKevCatalog(saved.customKevCatalog || null);
      }

      setHydrated(true);

      const allInitProfiles = [...DEFAULT_TECH_STACK_PROFILES, ...initialCustomProfiles];
      const initProfile =
        allInitProfiles.find((p) => p.id === initialProfileId) || allInitProfiles[0];
      void syncGlobalThreatRadar({
        source: initialSource,
        networkMode: initialMode,
        ecosystems: initProfile.ecosystems,
        repoPackages: saved?.packages || [],
        customKevCatalog: saved?.customKevCatalog || null,
      }).then((res) => {
        if (!isMounted) return;
        setRadarItems(res.items);
        setRadarLastSyncedAt(res.syncedAt);
        setRadarStatuses(res.statuses);
      });
    });

    return () => {
      isMounted = false;
      correlationAbortRef.current?.abort();
      githubAbortRef.current?.abort();
      unsub();
      unsubSync();
    };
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

  // Debounced IndexedDB persistence with optimistic revision check & visible error handling
  useEffect(() => {
    if (!hydrated) return;
    if (skipNextSaveRef.current) {
      skipNextSaveRef.current = false;
      return;
    }
    if (persistenceBlockedRef.current) return;
    const handle = window.setTimeout(() => {
      const snapshot: WorkspaceSnapshot = {
        version: WORKSPACE_SCHEMA_VERSION,
        revision: workspaceRevisionRef.current,
        exportedAt: new Date().toISOString(),
        workspaceName: 'VulnLens Local Workspace',
        networkMode,
        userRole,
        themeMode,
        alertCvssThreshold,
        browserNotificationsEnabled,
        intelligenceSource,
        refreshIntervalMinutes,
        activeProfileId,
        customProfiles,
        policyConfig,
        documents,
        packages,
        vitRecords,
        artifactRecords,
        findings,
        triageNotes,
        customKevCatalog,
      };
      void saveWorkspaceToDb(snapshot, workspaceRevisionRef.current)
        .then((nextRev) => {
          workspaceRevisionRef.current = nextRev;
          broadcastWorkspaceSync({
            type: 'WORKSPACE_UPDATED',
            tabId: tabIdRef.current,
            revision: nextRev,
          });
          handleSaveSucceeded(documents.length > 0);
        })
        .catch((err) => {
          if (err instanceof WorkspaceConflictError) {
            void loadWorkspaceFromDb().then((latest) => {
              if (latest) applySyncedSnapshot(latest, err.currentRevision);
            });
            setBannerMessage({
              tone: 'warning',
              text: 'Another open tab saved newer changes; synced latest workspace to prevent overwriting data.',
            });
            return;
          }
          // Sticky notice (not a dismissable banner) until a later save succeeds.
          reportStorageError(err);
        });
    }, 300);
    return () => window.clearTimeout(handle);
  }, [
    hydrated,
    networkMode,
    userRole,
    themeMode,
    alertCvssThreshold,
    browserNotificationsEnabled,
    intelligenceSource,
    refreshIntervalMinutes,
    activeProfileId,
    customProfiles,
    policyConfig,
    documents,
    packages,
    vitRecords,
    artifactRecords,
    findings,
    triageNotes,
    customKevCatalog,
    handleSaveSucceeded,
    reportStorageError,
    applySyncedSnapshot,
  ]);

  // Surface otherwise-silent background failures (expected cancellations are ignored).
  useEffect(() => {
    const onUnhandled = (event: PromiseRejectionEvent) => {
      if (isExpectedCancellation(event.reason)) {
        event.preventDefault();
        return;
      }
      const message = event.reason instanceof Error ? event.reason.message : undefined;
      setBannerMessage({
        tone: 'warning',
        text: `A background task failed: ${sanitizeErrorMessage(message)}`,
      });
    };
    window.addEventListener('unhandledrejection', onUnhandled);
    return () => window.removeEventListener('unhandledrejection', onUnhandled);
  }, []);

  const rebuildFromDocuments = useCallback(
    async (
      nextDocs: IngestedDocument[],
      modeOverride?: NetworkMode,
      kevOverride?: CisaKevCatalog | null,
      silentBanner = false
    ) => {
      const nextPackages: ParsedPackage[] = [];
      const nextVits: ServiceNowVitRecord[] = [];
      const nextArts: ArtifactScanRecord[] = [];
      let nextKev = kevOverride !== undefined ? kevOverride : customKevCatalog;

      const cache = parsedBundleCacheRef.current;
      const activeIds = new Set(nextDocs.map((d) => d.id));
      for (const cachedId of cache.keys()) {
        if (!activeIds.has(cachedId)) cache.delete(cachedId);
      }

      for (const doc of nextDocs) {
        let bundle = cache.get(doc.id);
        if (!bundle) {
          const res = parseSingleDocument(doc.filename, doc.rawContent, doc.fileType);
          if (res.ok) {
            bundle = res.value;
            cache.set(doc.id, bundle);
          }
        }
        if (bundle) {
          nextPackages.push(...bundle.packages);
          nextVits.push(...bundle.vits);
          nextArts.push(...bundle.artifacts);
          if (bundle.kevCatalog) nextKev = bundle.kevCatalog;
        }
      }

      setDocuments(nextDocs);
      setPackages(nextPackages);
      setVitRecords(nextVits);
      setArtifactRecords(nextArts);
      if (nextKev !== customKevCatalog) setCustomKevCatalog(nextKev);

      await runCorrelation({
        pkgs: nextPackages,
        vits: nextVits,
        arts: nextArts,
        mode: modeOverride || networkMode,
        kev: nextKev,
        silentBanner,
      });
    },
    [customKevCatalog, networkMode, runCorrelation]
  );

  const handleIngestFiles = useCallback(
    async (files: Array<{ filename: string; content: string; explicitType?: SourceFileType }>) => {
      const parsedDocs: IngestedDocument[] = [];
      let uploadedKev: CisaKevCatalog | null = customKevCatalog;
      const errors: string[] = [];

      for (const f of files) {
        const res = parseSingleDocument(f.filename, f.content, f.explicitType);
        if (res.ok) {
          if (res.value.kevCatalog) uploadedKev = res.value.kevCatalog;
          parsedBundleCacheRef.current.set(res.value.doc.id, res.value);
          parsedDocs.push(res.value.doc);
        } else {
          errors.push(`${f.filename}: ${res.error}`);
        }
      }

      if (errors.length > 0) {
        setBannerMessage({ tone: 'warning', text: `Parse notice — ${errors.join('; ')}` });
      }

      const existingFiltered = documents.filter(
        (d) => !parsedDocs.some((nd) => nd.filename.toLowerCase() === d.filename.toLowerCase())
      );
      const mergedDocs = [...existingFiltered, ...parsedDocs];
      await rebuildFromDocuments(mergedDocs, networkMode, uploadedKev);
    },
    [customKevCatalog, documents, networkMode, rebuildFromDocuments]
  );

  const handleScanGitHubRepo = useCallback(
    async (
      repoInput: string,
      options?: { token?: string }
    ): Promise<{ ok: boolean; message: string }> => {
      if (networkMode === 'AIR_GAPPED') {
        const msg =
          'Air-Gapped Mode blocks outbound GitHub requests. Switch to Live Mode to fetch a repository, or drop local manifests, lockfiles, SBOMs, Trivy, Grype, or SARIF files to scan 100% offline.';
        setBannerMessage({ tone: 'warning', text: msg });
        return { ok: false, message: msg };
      }

      githubAbortRef.current?.abort();
      const controller = new AbortController();
      githubAbortRef.current = controller;

      setIsScanning(true);
      setScanStatusText(`Connecting to GitHub for ${repoInput.trim()}...`);
      try {
        const scanned = await scanPublicGitHubRepo(
          repoInput,
          (status) => {
            if (!controller.signal.aborted) setScanStatusText(status);
          },
          controller.signal,
          { token: options?.token }
        );
        if (controller.signal.aborted) {
          return { ok: false, message: 'Previous GitHub scan cancelled.' };
        }
        const parsedDocs: IngestedDocument[] = [];
        for (const f of scanned.files) {
          const res = parseSingleDocument(f.filename, f.content);
          if (res.ok) {
            parsedBundleCacheRef.current.set(res.value.doc.id, res.value);
            parsedDocs.push(res.value.doc);
          }
        }
        if (parsedDocs.length === 0) {
          const msg = `Fetched ${scanned.files.length} file(s) from ${scanned.repoFullName}, but none contained parseable dependencies.`;
          setBannerMessage({ tone: 'warning', text: msg });
          return { ok: false, message: msg };
        }

        const existingFiltered = documents.filter(
          (d) => !parsedDocs.some((nd) => nd.filename.toLowerCase() === d.filename.toLowerCase())
        );
        const mergedDocs = [...existingFiltered, ...parsedDocs];
        setActiveScreen('repo');
        const notices: string[] = [];
        if (scanned.isPrivate) {
          notices.push('private repo via session PAT');
        } else if (scanned.authenticated) {
          notices.push('PAT authenticated');
        }
        if (scanned.fromCache) {
          notices.push('served from 5m local cache');
        }
        if (scanned.failedCount > 0) {
          notices.push(`${scanned.failedCount} manifest download${scanned.failedCount === 1 ? '' : 's'} failed`);
        }
        if (scanned.skippedCount > 0) {
          notices.push(`${scanned.skippedCount} deeper manifests skipped`);
        }
        if (scanned.treeTruncated) {
          notices.push('large repo tree truncated by GitHub API');
        }
        const extraNote = notices.length > 0 ? ` (${notices.join('; ')})` : '';
        const successMsg = `Scanned ${scanned.repoFullName}@${scanned.branch} — ${parsedDocs.length} manifest${parsedDocs.length === 1 ? '' : 's'} imported & saved locally for offline triage${extraNote}.`;
        setBannerMessage({ tone: scanned.failedCount > 0 ? 'warning' : 'success', text: successMsg });
        await rebuildFromDocuments(mergedDocs, networkMode, customKevCatalog, true);
        return { ok: true, message: successMsg };
      } catch (err) {
        if (controller.signal.aborted) {
          return { ok: false, message: 'GitHub scan cancelled.' };
        }
        const msg =
          err instanceof Error ? err.message : 'Unable to fetch manifests from GitHub repository.';
        setBannerMessage({ tone: 'warning', text: msg });
        return { ok: false, message: msg };
      } finally {
        if (githubAbortRef.current === controller) {
          setIsScanning(false);
          setScanStatusText('');
        }
      }
    },
    [customKevCatalog, documents, networkMode, rebuildFromDocuments]
  );

  const handleLoadSampleSandbox = useCallback(async () => {
    try {
      const sampleDocs: IngestedDocument[] = [];
      for (const sf of SAMPLE_ENTERPRISE_FILES) {
        const res = parseSingleDocument(sf.filename, sf.content, sf.fileType);
        if (res.ok) {
          parsedBundleCacheRef.current.set(res.value.doc.id, res.value);
          sampleDocs.push(res.value.doc);
        }
      }
      setActiveScreen('repo');
      setBannerMessage({
        tone: 'success',
        text: 'Loaded Enterprise Sample Repo (pom.xml, package.json, requirements.txt, Dockerfile, ServiceNow VIT CSV, JFrog Xray JSON) locally.',
      });
      await rebuildFromDocuments(sampleDocs, networkMode, customKevCatalog, true);
    } catch (err) {
      setBannerMessage({
        tone: 'warning',
        text:
          err instanceof Error
            ? `Failed to load sample repo: ${err.message}`
            : 'Unable to load sample enterprise repository.',
      });
    }
  }, [customKevCatalog, networkMode, rebuildFromDocuments]);

  const handleChangeNetworkMode = useCallback(
    async (nextMode: NetworkMode) => {
      if (nextMode === 'AIR_GAPPED') {
        correlationAbortRef.current?.abort();
        githubAbortRef.current?.abort();
      }
      setNetworkMode(nextMode);
      setNetworkModeGuard(nextMode);
      await refreshRadarFeed({ mode: nextMode });
      if (packages.length > 0 || vitRecords.length > 0 || artifactRecords.length > 0) {
        await runCorrelation({
          pkgs: packages,
          vits: vitRecords,
          arts: artifactRecords,
          mode: nextMode,
          kev: customKevCatalog,
        });
      }
    },
    [artifactRecords, customKevCatalog, packages, refreshRadarFeed, runCorrelation, vitRecords]
  );

  const handleChangeIntelligenceSource = useCallback(
    async (nextSource: IntelligenceSource) => {
      setIntelligenceSource(nextSource);
      await refreshRadarFeed({ source: nextSource });
    },
    [refreshRadarFeed]
  );

  const handleSaveTriageNote = useCallback(
    (note: TriageNote) => {
      setTriageNotes((prev) => ({ ...prev, [note.findingId]: note }));
      if (persistenceBlockedRef.current) return;
      void saveTriageNoteToDb(note).catch(reportStorageError);
    },
    [reportStorageError]
  );

  const handleBulkSaveTriageNotes = useCallback(
    (notes: readonly TriageNote[]) => {
      if (notes.length === 0) return;
      setTriageNotes((prev) => {
        const next = { ...prev };
        for (const note of notes) {
          next[note.findingId] = note;
        }
        return next;
      });
      if (persistenceBlockedRef.current) return;
      void saveTriageNotesBatchToDb(notes).catch(reportStorageError);
    },
    [reportStorageError]
  );

  const handleExportWorkspace = useCallback(() => {
    exportWorkspaceSnapshot({
      version: WORKSPACE_SCHEMA_VERSION,
      exportedAt: new Date().toISOString(),
      workspaceName: 'VulnLens Local Workspace',
      networkMode,
      userRole,
      themeMode,
      alertCvssThreshold,
      browserNotificationsEnabled,
      intelligenceSource,
      refreshIntervalMinutes,
      activeProfileId,
      customProfiles,
      policyConfig,
      documents,
      packages,
      vitRecords,
      artifactRecords,
      findings,
      triageNotes,
      customKevCatalog,
    });
  }, [
    activeProfileId,
    alertCvssThreshold,
    artifactRecords,
    browserNotificationsEnabled,
    customKevCatalog,
    customProfiles,
    documents,
    findings,
    intelligenceSource,
    networkMode,
    packages,
    policyConfig,
    refreshIntervalMinutes,
    themeMode,
    triageNotes,
    userRole,
    vitRecords,
  ]);

  const handleImportWorkspace = useCallback(async (content: string) => {
    try {
      const parsed = sanitizeImportedWorkspace(content);
      const nextMode: NetworkMode =
        parsed.networkMode === 'AIR_GAPPED' ? 'AIR_GAPPED' : 'LIVE_OSV';
      setNetworkMode(nextMode);
      setNetworkModeGuard(nextMode);
      if (parsed.userRole) setUserRole(parsed.userRole);
      if (parsed.themeMode) setThemeMode(parsed.themeMode);
      if (parsed.alertCvssThreshold !== undefined) {
        setAlertCvssThreshold(parsed.alertCvssThreshold);
      }
      if (parsed.intelligenceSource) setIntelligenceSource(parsed.intelligenceSource);
      if (parsed.refreshIntervalMinutes !== undefined) {
        setRefreshIntervalMinutes(parsed.refreshIntervalMinutes);
      }
      if (parsed.customProfiles) setCustomProfiles(parsed.customProfiles);
      if (parsed.activeProfileId) setActiveProfileId(parsed.activeProfileId);
      if (parsed.policyConfig) setPolicyConfig(parsed.policyConfig);
      parsedBundleCacheRef.current.clear();
      setDocuments(parsed.documents || []);
      setPackages(parsed.packages || []);
      setVitRecords(parsed.vitRecords || []);
      setArtifactRecords(parsed.artifactRecords || []);
      setFindings(parsed.findings || []);
      setTriageNotes(parsed.triageNotes || {});
      setCustomKevCatalog(parsed.customKevCatalog || null);
      setActiveScreen('repo');
      setBannerMessage({
        tone: 'success',
        text: `Imported workspace (${(parsed.documents || []).length} sources, ${(parsed.findings || []).length} findings) into IndexedDB.`,
      });
    } catch (err) {
      setBannerMessage({
        tone: 'warning',
        text: err instanceof Error ? err.message : 'Failed to import workspace JSON.',
      });
    }
  }, []);

  const handleConfirmWipe = useCallback(async () => {
    correlationAbortRef.current?.abort();
    githubAbortRef.current?.abort();
    parsedBundleCacheRef.current.clear();
    clearGitHubScanCache();
    await wipeAllLocalStorage();
    workspaceRevisionRef.current = 0;
    // Storage is empty now, so an explicit wipe also ends any "saving paused / failed" state
    // (the user chose to discard that data).
    persistenceBlockedRef.current = false;
    saveErrorActiveRef.current = false;
    setPersistenceIssue(null);
    broadcastWorkspaceSync({ type: 'WORKSPACE_WIPED', tabId: tabIdRef.current, revision: 0 });
    setDocuments([]);
    setPackages([]);
    setVitRecords([]);
    setArtifactRecords([]);
    setFindings([]);
    setTriageNotes({});
    setCustomKevCatalog(null);
    setCustomProfiles([]);
    setActiveProfileId('profile-all');
    setPolicyConfig(DEFAULT_POLICY);
    setBannerMessage({
      tone: 'info',
      text: 'All local IndexedDB stores, radar caches, OSV caches, and triage notes have been wiped.',
    });
  }, []);

  const handleUploadKevCatalog = useCallback(
    async (content: string) => {
      const catalog = parseCisaKevJson(content);
      setCustomKevCatalog(catalog);
      await refreshRadarFeed({ kev: catalog });
      await runCorrelation({
        pkgs: packages,
        vits: vitRecords,
        arts: artifactRecords,
        mode: networkMode,
        kev: catalog,
      });
    },
    [artifactRecords, networkMode, packages, refreshRadarFeed, runCorrelation, vitRecords]
  );

  const handleChangeRefreshInterval = useCallback(
    (mins: RefreshIntervalMinutes) => {
      setRefreshIntervalMinutes(mins);
      setNextRefreshAt(networkMode === 'LIVE_OSV' && mins > 0 ? Date.now() + mins * 60_000 : null);
    },
    [networkMode]
  );

  const handleRefreshRadarNow = useCallback(() => {
    if (networkMode === 'LIVE_OSV' && refreshIntervalMinutes > 0) {
      setNextRefreshAt(Date.now() + refreshIntervalMinutes * 60_000);
    }
    void refreshRadarFeed();
  }, [networkMode, refreshIntervalMinutes, refreshRadarFeed]);

  const handleSelectProfile = useCallback(
    (id: string) => {
      setActiveProfileId(id);
      const chosen = allProfiles.find((p) => p.id === id);
      if (chosen && networkMode === 'LIVE_OSV') {
        void refreshRadarFeed({ profile: chosen });
      }
    },
    [allProfiles, networkMode, refreshRadarFeed]
  );

  const handleCreateProfile = useCallback((profile: TechStackProfile) => {
    setCustomProfiles((prev) => [...prev, profile]);
  }, []);

  const handleDeleteProfile = useCallback(
    (id: string) => {
      setCustomProfiles((prev) => prev.filter((p) => p.id !== id));
      if (activeProfileId === id) setActiveProfileId('profile-all');
    },
    [activeProfileId]
  );

  return {
    activeScreen,
    setActiveScreen,
    userRole,
    setUserRole,
    themeMode,
    setThemeMode,
    handleToggleTheme,
    alertCvssThreshold,
    setAlertCvssThreshold,
    policyConfig,
    setPolicyConfig,
    browserNotificationsEnabled,
    networkMode,
    intelligenceSource,
    refreshIntervalMinutes,
    nextRefreshAt,
    allProfiles,
    activeProfileId,
    radarItems,
    radarStatuses,
    radarLastSyncedAt,
    isRadarSyncing,
    liveSearchResult,
    isLiveSearching,
    documents,
    packages,
    vitRecords,
    artifactRecords,
    findings,
    triageNotes,
    customKevCatalog,
    isScanning,
    scanStatusText,
    bannerMessage,
    setBannerMessage,
    persistenceIssue,
    blockedAuditCount,
    runCorrelation,
    rebuildFromDocuments,
    handleToggleBrowserNotifications,
    handleIngestFiles,
    handleScanGitHubRepo,
    handleLoadSampleSandbox,
    handleChangeNetworkMode,
    handleChangeIntelligenceSource,
    handleSaveTriageNote,
    handleBulkSaveTriageNotes,
    handleExportWorkspace,
    handleImportWorkspace,
    handleConfirmWipe,
    handleUploadKevCatalog,
    handleChangeRefreshInterval,
    handleRefreshRadarNow,
    handleRunLiveGlobalSearch,
    handleClearLiveSearch,
    handleSelectProfile,
    handleCreateProfile,
    handleDeleteProfile,
  };
}
