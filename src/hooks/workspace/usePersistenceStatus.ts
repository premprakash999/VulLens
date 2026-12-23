import { useCallback, useRef, useState } from 'react';
import type { PersistenceIssue, SetBannerMessage } from '@/src/hooks/workspace/types';
import {
  getStorageHeadroom,
  isQuotaExceededError,
  requestPersistentStorage,
} from '@/src/lib/indexeddb';
import { sanitizeErrorMessage } from '@/src/lib/sanitize';

/** Fraction of the origin storage quota at which we warn once per session. */
const STORAGE_WARN_FRACTION = 0.9;

/**
 * Local-save health: the sticky "saving failed / paused / storage full" notice, recovery
 * banner, one-time persistent-storage request and near-quota warning.
 */
export function usePersistenceStatus(setBannerMessage: SetBannerMessage) {
  const [persistenceIssue, setPersistenceIssue] = useState<PersistenceIssue | null>(null);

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
  }, [setBannerMessage]);

  return {
    persistenceIssue,
    setPersistenceIssue,
    persistenceBlockedRef,
    saveErrorActiveRef,
    reportStorageError,
    handleSaveSucceeded,
  };
}
