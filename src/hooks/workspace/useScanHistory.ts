import { useCallback, useEffect, useRef, useState } from 'react';
import { loadScanHistoryFromDb, recordScanHistoryToDb } from '@/src/lib/indexeddb';
import { buildScanHistoryEntry, type ScanHistoryEntry } from '@/src/lib/scan-history';
import type {
  CorrelatedFinding,
  IngestedDocument,
  ParsedPackage,
  TriageNote,
} from '@/src/types/vulnlens';

interface UseScanHistoryParams {
  readonly documents: readonly IngestedDocument[];
  readonly packages: readonly ParsedPackage[];
  readonly findings: readonly CorrelatedFinding[];
  readonly triageNotes: Readonly<Record<string, TriageNote>>;
  readonly isScanning: boolean;
  readonly persistenceBlocked: boolean;
}

export function useScanHistory({
  documents,
  packages,
  findings,
  triageNotes,
  isScanning,
  persistenceBlocked,
}: UseScanHistoryParams) {
  const [scanHistory, setScanHistory] = useState<readonly ScanHistoryEntry[]>([]);
  const lastSignatureRef = useRef<string>('');

  const refreshScanHistory = useCallback(async () => {
    const list = await loadScanHistoryFromDb();
    setScanHistory(list);
    if (list[0]) {
      lastSignatureRef.current = list[0].signature;
    }
  }, []);

  const clearScanHistoryState = useCallback(() => {
    lastSignatureRef.current = '';
    setScanHistory([]);
  }, []);

  useEffect(() => {
    void refreshScanHistory();
  }, [refreshScanHistory]);

  useEffect(() => {
    if (isScanning || persistenceBlocked || documents.length === 0) return;

    const timer = setTimeout(() => {
      const label =
        documents.length === 1
          ? documents[0].filename
          : `${documents.length} manifests (${packages.length} pkgs)`;
      const entry = buildScanHistoryEntry({
        findings,
        triageNotes,
        documentCount: documents.length,
        packageCount: packages.length,
        label,
      });

      if (entry.signature === lastSignatureRef.current) return;
      lastSignatureRef.current = entry.signature;

      recordScanHistoryToDb(entry)
        .then(() => loadScanHistoryFromDb())
        .then((list) => setScanHistory(list))
        .catch(() => {
          // Quota / persistence errors are surfaced by the primary workspace persistence banner
        });
    }, 180);

    return () => clearTimeout(timer);
  }, [documents, packages.length, findings, triageNotes, isScanning, persistenceBlocked]);

  return {
    scanHistory,
    refreshScanHistory,
    clearScanHistoryState,
  };
}
