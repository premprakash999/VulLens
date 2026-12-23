import { type Dispatch, type SetStateAction, useCallback, useRef } from 'react';
import { maybeSendBrowserNotification } from '@/src/hooks/workspace/useBrowserNotifications';
import type { SetBannerMessage } from '@/src/hooks/workspace/types';
import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { hydrateFindingsWithLiveEpss } from '@/src/lib/epss-client';
import { matchBundledAdvisories, packageKey, queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  CorrelatedFinding,
  NetworkMode,
  ParsedPackage,
  ServiceNowVitRecord,
} from '@/src/types/vulnlens';

interface CorrelationRunnerInputs {
  readonly alertCvssThreshold: number;
  readonly browserNotificationsEnabled: boolean;
  readonly setFindings: Dispatch<SetStateAction<CorrelatedFinding[]>>;
  readonly setIsScanning: Dispatch<SetStateAction<boolean>>;
  readonly setScanStatusText: Dispatch<SetStateAction<string>>;
  readonly setBannerMessage: SetBannerMessage;
}

/**
 * Three-phase correlation: instant bundled-snapshot results, then live OSV.dev enrichment,
 * then FIRST.org EPSS hydration. A newer run (or an abort) makes older runs discard their output.
 */
export function useCorrelationRunner({
  alertCvssThreshold,
  browserNotificationsEnabled,
  setFindings,
  setIsScanning,
  setScanStatusText,
  setBannerMessage,
}: CorrelationRunnerInputs) {
  const correlationGenRef = useRef(0);
  const correlationAbortRef = useRef<AbortController | null>(null);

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
    [
      alertCvssThreshold,
      browserNotificationsEnabled,
      setBannerMessage,
      setFindings,
      setIsScanning,
      setScanStatusText,
    ]
  );

  return { runCorrelation, correlationGenRef, correlationAbortRef };
}
