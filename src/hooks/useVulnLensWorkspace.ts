import { useCallback, useEffect, useRef, useState } from 'react';
import { DEFAULT_TECH_STACK_PROFILES } from '@/src/data/radar-snapshot';
import { SAMPLE_ENTERPRISE_FILES } from '@/src/data/sample-sandbox';
import type { ActiveScreen, BannerMessage } from '@/src/hooks/workspace/types';
import { useBrowserNotifications } from '@/src/hooks/workspace/useBrowserNotifications';
import { useCorrelationRunner } from '@/src/hooks/workspace/useCorrelationRunner';
import { usePersistenceStatus } from '@/src/hooks/workspace/usePersistenceStatus';
import { useScanHistory } from '@/src/hooks/workspace/useScanHistory';
import { useTechStackProfiles } from '@/src/hooks/workspace/useTechStackProfiles';
import { useThemeMode } from '@/src/hooks/workspace/useThemeMode';
import { useThreatRadar } from '@/src/hooks/workspace/useThreatRadar';
import type { ParsedDocumentBundle } from '@/src/lib/document-service';
import { exportWorkspaceSnapshot } from '@/src/lib/exporters';
import { clearGitHubScanCache, scanPublicGitHubRepo } from '@/src/lib/github-scanner';
import { parseDocumentsOffMainThread } from '@/src/lib/parser-worker-client';
import {
  broadcastWorkspaceSync,
  loadWorkspaceFromDb,
  loadWorkspaceRecordFromDb,
  saveTriageNoteToDb,
  saveTriageNotesBatchToDb,
  saveWorkspaceToDb,
  subscribeWorkspaceSync,
  wipeAllLocalStorage,
  WorkspaceConflictError,
} from '@/src/lib/indexeddb';
import {
  installFetchAirGapGuard,
  setNetworkModeGuard,
  subscribeNetworkAudit,
} from '@/src/lib/network-guard';
import { parseAgenticProfileSetting } from '@/src/lib/agentic-detection';
import { parseCisaKevJson } from '@/src/lib/parsers';
import { DEFAULT_POLICY, parsePolicyConfig } from '@/src/lib/policy-engine';
import {
  generateSafeId,
  resolveImportedNetworkMode,
  sanitizeErrorMessage,
  sanitizeImportedWorkspace,
} from '@/src/lib/sanitize';
import { syncGlobalThreatRadar } from '@/src/lib/threat-radar';
import { initRustWasmEngine } from '@/src/lib/wasm-bridge';
import {
  mergeWorkspaceSettings,
  resolveSnapshotSettings,
  type WorkspaceSettings,
} from '@/src/lib/workspace-merge';
import { buildWorkspaceSnapshot } from '@/src/lib/workspace-snapshot';
import type {
  AgenticProfileSetting,
  ArtifactScanRecord,
  CisaKevCatalog,
  CorrelatedFinding,
  IngestedDocument,
  IntelligenceSource,
  NetworkMode,
  ParsedPackage,
  PolicyConfig,
  RefreshIntervalMinutes,
  ServiceNowVitRecord,
  SourceFileType,
  ThemeMode,
  TriageNote,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

export type { ActiveScreen, BannerMessage, PersistenceIssue } from '@/src/hooks/workspace/types';

function isExpectedCancellation(reason: unknown): boolean {
  const name = (reason as { name?: unknown } | null)?.name;
  return name === 'AbortError' || name === 'AirGapBlockedError';
}

export function useVulnLensWorkspace() {
  const [activeScreen, setActiveScreen] = useState<ActiveScreen>('home');
  const [userRole, setUserRole] = useState<UserRole>('dev');
  const [alertCvssThreshold, setAlertCvssThreshold] = useState<number>(8.0);
  const [policyConfig, setPolicyConfig] = useState<PolicyConfig>(DEFAULT_POLICY);
  const [agenticProfile, setAgenticProfile] = useState<AgenticProfileSetting | null>(null);

  const [networkMode, setNetworkMode] = useState<NetworkMode>('LIVE_OSV');
  const [intelligenceSource, setIntelligenceSource] = useState<IntelligenceSource>('UNIFIED');
  const [refreshIntervalMinutes, setRefreshIntervalMinutes] = useState<RefreshIntervalMinutes>(5);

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

  // Concurrency guards & parse memoization (prevents stale-write races & redundant re-parsing)
  const githubAbortRef = useRef<AbortController | null>(null);
  const packagesRef = useRef<ParsedPackage[]>(packages);
  packagesRef.current = packages;
  const parsedBundleCacheRef = useRef<Map<string, ParsedDocumentBundle>>(new Map());
  const tabIdRef = useRef<string>(generateSafeId('tab'));
  const workspaceRevisionRef = useRef<number>(0);
  const skipNextSaveRef = useRef<boolean>(false);

  // Focused sub-hooks: each owns its own state; this hook coordinates them.
  const { themeMode, setThemeMode, handleToggleTheme } = useThemeMode();
  const {
    persistenceIssue,
    setPersistenceIssue,
    persistenceBlockedRef,
    saveErrorActiveRef,
    reportStorageError,
    handleSaveSucceeded,
  } = usePersistenceStatus(setBannerMessage);
  const {
    browserNotificationsEnabled,
    setBrowserNotificationsEnabled,
    handleToggleBrowserNotifications,
  } = useBrowserNotifications(alertCvssThreshold, setBannerMessage);
  const {
    customProfiles,
    setCustomProfiles,
    activeProfileId,
    setActiveProfileId,
    allProfiles,
    activeProfile,
    handleCreateProfile,
    handleDeleteProfile,
  } = useTechStackProfiles();
  const {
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
  } = useThreatRadar({
    hydrated,
    networkMode,
    intelligenceSource,
    refreshIntervalMinutes,
    activeProfile,
    customKevCatalog,
    packagesRef,
  });
  const { runCorrelation, correlationGenRef, correlationAbortRef } = useCorrelationRunner({
    alertCvssThreshold,
    browserNotificationsEnabled,
    setFindings,
    setIsScanning,
    setScanStatusText,
    setBannerMessage,
  });
  const { scanHistory, clearScanHistoryState } = useScanHistory({
    documents,
    packages,
    findings,
    triageNotes,
    isScanning,
    persistenceBlocked: !hydrated || persistenceIssue !== null,
  });

  // The two local sides of the cross-tab settings merge in applySyncedSnapshot: this render's
  // settings, and the settings storage held when this tab last loaded, saved or synced it.
  const currentSettings: WorkspaceSettings = {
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
    agenticProfile,
  };
  const currentSettingsRef = useRef<WorkspaceSettings>(currentSettings);
  currentSettingsRef.current = currentSettings;
  const syncedSettingsRef = useRef<WorkspaceSettings>(currentSettings);

  /**
   * Replaces this tab's in-memory workspace data with a snapshot another tab just saved, and
   * takes that tab's settings too: otherwise this tab's next save would silently write its stale
   * settings back (e.g. undo an Air-Gap switch made in the other tab).
   *
   * A setting this tab changed that is not in storage yet (its debounced save was still pending,
   * or lost the revision race) is kept rather than overwritten, and the merged workspace is saved
   * again on top of the other tab's snapshot. Without this, toggling a setting while another tab
   * was saving scan results could quietly undo the toggle.
   */
  const applySyncedSnapshot = useCallback((latest: WorkspaceSnapshot, fallbackRevision: number) => {
    const local = currentSettingsRef.current;
    const remote = resolveSnapshotSettings(latest, local);
    const { settings, keptLocal } = mergeWorkspaceSettings(syncedSettingsRef.current, local, remote);
    syncedSettingsRef.current = remote;
    workspaceRevisionRef.current = latest.revision ?? fallbackRevision;
    // Skip the next save only when this tab holds nothing that storage lacks.
    skipNextSaveRef.current = keptLocal.length === 0;
    // Any in-flight correlation was computed from the data we are about to replace.
    correlationAbortRef.current?.abort();
    correlationGenRef.current++;
    parsedBundleCacheRef.current.clear();
    if (settings.networkMode === 'AIR_GAPPED') githubAbortRef.current?.abort();
    setNetworkMode(settings.networkMode);
    setNetworkModeGuard(settings.networkMode);
    setUserRole(settings.userRole);
    setThemeMode(settings.themeMode);
    setAlertCvssThreshold(settings.alertCvssThreshold);
    setBrowserNotificationsEnabled(settings.browserNotificationsEnabled);
    setIntelligenceSource(settings.intelligenceSource);
    setRefreshIntervalMinutes(settings.refreshIntervalMinutes);
    setCustomProfiles(settings.customProfiles);
    setActiveProfileId(settings.activeProfileId);
    setPolicyConfig(settings.policyConfig);
    setAgenticProfile(settings.agenticProfile);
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
        setAgenticProfile(null);
        syncedSettingsRef.current = {
          ...syncedSettingsRef.current,
          policyConfig: DEFAULT_POLICY,
          agenticProfile: null,
        };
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
      const initialPolicy: PolicyConfig = saved?.policyConfig
        ? parsePolicyConfig(saved.policyConfig)
        : DEFAULT_POLICY;
      const initialAgenticProfile = parseAgenticProfileSetting(saved?.agenticProfile);
      setAgenticProfile(initialAgenticProfile);
      syncedSettingsRef.current = {
        networkMode: initialMode,
        userRole: initialRole,
        themeMode: initialTheme,
        alertCvssThreshold: initialThreshold,
        browserNotificationsEnabled: initialNotifs,
        intelligenceSource: initialSource,
        refreshIntervalMinutes: initialInterval,
        activeProfileId: initialProfileId,
        customProfiles: initialCustomProfiles,
        policyConfig: initialPolicy,
        agenticProfile: initialAgenticProfile,
      };

      if (saved) {
        workspaceRevisionRef.current = saved.revision ?? 0;
        skipNextSaveRef.current = true;
        if (saved.policyConfig) setPolicyConfig(initialPolicy);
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
        applyRadarSyncResult(res);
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

  // Debounced IndexedDB persistence with optimistic revision check & visible error handling
  useEffect(() => {
    if (!hydrated) return;
    if (skipNextSaveRef.current) {
      skipNextSaveRef.current = false;
      return;
    }
    if (persistenceBlockedRef.current) return;
    const handle = window.setTimeout(() => {
      const snapshot: WorkspaceSnapshot = buildWorkspaceSnapshot(
        {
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
          agenticProfile,
          documents,
          packages,
          vitRecords,
          artifactRecords,
          findings,
          triageNotes,
          customKevCatalog,
        },
        workspaceRevisionRef.current
      );
      void saveWorkspaceToDb(snapshot, workspaceRevisionRef.current)
        .then((nextRev) => {
          workspaceRevisionRef.current = nextRev;
          syncedSettingsRef.current = {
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
            agenticProfile,
          };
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
    agenticProfile,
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

      const uncachedDocs = nextDocs.filter((doc) => !cache.has(doc.id));
      if (uncachedDocs.length > 0) {
        const parsedResults = await parseDocumentsOffMainThread(
          uncachedDocs.map((doc) => ({
            filename: doc.filename,
            content: doc.rawContent,
            explicitType: doc.fileType,
          }))
        );
        for (let i = 0; i < uncachedDocs.length; i++) {
          const res = parsedResults[i];
          if (res?.ok) {
            cache.set(uncachedDocs[i].id, res.value);
          }
        }
      }

      for (const doc of nextDocs) {
        const bundle = cache.get(doc.id);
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

      const batchResults = await parseDocumentsOffMainThread(files);
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const res = batchResults[i];
        if (res?.ok) {
          if (res.value.kevCatalog) uploadedKev = res.value.kevCatalog;
          parsedBundleCacheRef.current.set(res.value.doc.id, res.value);
          parsedDocs.push(res.value.doc);
        } else {
          errors.push(`${f.filename}: ${res ? res.error : 'Unable to parse document'}`);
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
        const batchResults = await parseDocumentsOffMainThread(scanned.files, {
          signal: controller.signal,
        });
        for (const res of batchResults) {
          if (res?.ok) {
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
      const batchResults = await parseDocumentsOffMainThread(
        SAMPLE_ENTERPRISE_FILES.map((sf) => ({
          filename: sf.filename,
          content: sf.content,
          explicitType: sf.fileType,
        }))
      );
      for (const res of batchResults) {
        if (res?.ok) {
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
    exportWorkspaceSnapshot(
      buildWorkspaceSnapshot({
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
        agenticProfile,
        documents,
        packages,
        vitRecords,
        artifactRecords,
        findings,
        triageNotes,
        customKevCatalog,
      })
    );
  }, [
    activeProfileId,
    agenticProfile,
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

  const handleImportWorkspace = useCallback(
    async (content: string) => {
      try {
        const parsed = sanitizeImportedWorkspace(content);
        const { nextMode, preservedAirGap } = resolveImportedNetworkMode(
          networkMode,
          parsed.networkMode
        );
        if (nextMode === 'AIR_GAPPED') {
          githubAbortRef.current?.abort();
        }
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
        if (parsed.agenticProfile !== undefined) setAgenticProfile(parsed.agenticProfile);
        parsedBundleCacheRef.current.clear();
        setDocuments(parsed.documents || []);
        setPackages(parsed.packages || []);
        setVitRecords(parsed.vitRecords || []);
        setArtifactRecords(parsed.artifactRecords || []);
        setFindings(parsed.findings || []);
        setTriageNotes(parsed.triageNotes || {});
        setCustomKevCatalog(parsed.customKevCatalog || null);
        setActiveScreen('repo');
        const baseSummary = `Imported workspace (${(parsed.documents || []).length} sources, ${(parsed.findings || []).length} findings) into IndexedDB.`;
        setBannerMessage({
          tone: preservedAirGap ? 'warning' : 'success',
          text: preservedAirGap
            ? `${baseSummary} Strict Air-Gapped Mode preserved (imported workspace requested Live Mode).`
            : baseSummary,
        });
      } catch (err) {
        setBannerMessage({
          tone: 'warning',
          text: err instanceof Error ? err.message : 'Failed to import workspace JSON.',
        });
      }
    },
    [networkMode]
  );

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
    clearScanHistoryState();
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
    setAgenticProfile(null);
    setBannerMessage({
      tone: 'info',
      text: 'All local IndexedDB stores, radar caches, OSV caches, and triage notes have been wiped.',
    });
  }, [clearScanHistoryState]);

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
    [networkMode, setNextRefreshAt]
  );

  const handleRefreshRadarNow = useCallback(() => {
    if (networkMode === 'LIVE_OSV' && refreshIntervalMinutes > 0) {
      setNextRefreshAt(Date.now() + refreshIntervalMinutes * 60_000);
    }
    void refreshRadarFeed();
  }, [networkMode, refreshIntervalMinutes, refreshRadarFeed, setNextRefreshAt]);

  const handleSelectProfile = useCallback(
    (id: string) => {
      setActiveProfileId(id);
      const chosen = allProfiles.find((p) => p.id === id);
      if (chosen && networkMode === 'LIVE_OSV') {
        void refreshRadarFeed({ profile: chosen });
      }
    },
    [allProfiles, networkMode, refreshRadarFeed, setActiveProfileId]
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
    agenticProfile,
    setAgenticProfile,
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
    scanHistory,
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
