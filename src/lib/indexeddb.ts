import { parseAgenticProfileSetting } from '@/src/lib/agentic-detection';
import { parsePolicyConfig } from '@/src/lib/policy-engine';
import { sanitizeTriageNotesMap } from '@/src/lib/sanitize';
import {
  areScanEntriesEquivalent,
  type ScanHistoryEntry,
  validateScanHistoryEntry,
} from '@/src/lib/scan-history';
import type {
  IntelligenceSource,
  NetworkMode,
  OsvAdvisory,
  RadarVulnerability,
  RefreshIntervalMinutes,
  ThemeMode,
  TriageNote,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export const WORKSPACE_SCHEMA_VERSION = '2.3.0';

const ALLOWED_ROLES = new Set<UserRole>(['dev', 'architect', 'po', 'manager', 'seceng']);
const ALLOWED_THEMES = new Set<ThemeMode>(['light', 'dark']);
const ALLOWED_SOURCES = new Set<IntelligenceSource>(['UNIFIED', 'GHSA', 'OSV', 'NVD', 'CISA_KEV']);
const ALLOWED_INTERVALS = new Set<RefreshIntervalMinutes>([0, 5, 15, 30]);

const DB_NAME = 'vulnlens_local_workbench_v1';
// v4: adds bounded `scan_history` store indexed by `recordedAt` for posture diffing.
const DB_VERSION = 4;

/** Upper bound on cached OSV advisories; oldest (by cachedAt) are evicted beyond this. */
export const OSV_CACHE_MAX_ENTRIES = 5000;
/** Upper bound on persisted scan history posture snapshots; oldest (by recordedAt) are evicted. */
export const SCAN_HISTORY_MAX_ENTRIES = 50;

const STORE_WORKSPACE = 'workspace';
const STORE_OSV_CACHE = 'osv_cache';
const STORE_TRIAGE_NOTES = 'triage_notes';
const STORE_RADAR_CACHE = 'radar_cache';
const STORE_SCAN_HISTORY = 'scan_history';

const SYNC_CHANNEL_NAME = 'vulnlens_workspace_sync_v1';

export class WorkspaceConflictError extends Error {
  readonly currentRevision: number;
  constructor(currentRevision: number) {
    super(
      `Workspace was updated in another browser tab (revision ${currentRevision}). Syncing latest state to prevent data loss.`
    );
    this.name = 'WorkspaceConflictError';
    this.currentRevision = currentRevision;
  }
}

export interface WorkspaceSyncEvent {
  readonly type: 'WORKSPACE_UPDATED' | 'WORKSPACE_WIPED';
  readonly tabId: string;
  readonly revision: number;
}

export function broadcastWorkspaceSync(event: WorkspaceSyncEvent): void {
  if (typeof BroadcastChannel === 'undefined') return;
  try {
    const ch = new BroadcastChannel(SYNC_CHANNEL_NAME);
    ch.postMessage(event);
    ch.close();
  } catch {
    // ignore BroadcastChannel failures in restricted contexts
  }
}

export function subscribeWorkspaceSync(
  tabId: string,
  onEvent: (event: WorkspaceSyncEvent) => void
): () => void {
  if (typeof BroadcastChannel === 'undefined') return () => {};
  try {
    const ch = new BroadcastChannel(SYNC_CHANNEL_NAME);
    ch.onmessage = (msg: MessageEvent<unknown>) => {
      const data = msg.data as Partial<WorkspaceSyncEvent> | null;
      if (
        !data ||
        typeof data !== 'object' ||
        data.tabId === tabId ||
        (data.type !== 'WORKSPACE_UPDATED' && data.type !== 'WORKSPACE_WIPED')
      ) {
        return;
      }
      onEvent({
        type: data.type,
        tabId: String(data.tabId || ''),
        revision: typeof data.revision === 'number' && Number.isFinite(data.revision) ? data.revision : 0,
      });
    };
    return () => {
      ch.close();
    };
  } catch {
    return () => {};
  }
}

/**
 * Validates and migrates a persisted IndexedDB workspace snapshot to the current schema.
 * Returns null if the stored payload is unrecoverably corrupted instead of crashing startup.
 */
export function migrateAndValidateWorkspaceSnapshot(raw: unknown): WorkspaceSnapshot | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;

  const isObj = (v: unknown): v is Record<string, unknown> =>
    Boolean(v) && typeof v === 'object' && !Array.isArray(v);

  const documents = Array.isArray(r.documents)
    ? r.documents.filter((d) => isObj(d) && typeof d.id === 'string' && typeof d.filename === 'string')
    : [];
  const packages = Array.isArray(r.packages)
    ? r.packages.filter((p) => isObj(p) && typeof p.name === 'string' && typeof p.ecosystem === 'string')
    : [];
  const vitRecords = Array.isArray(r.vitRecords)
    ? r.vitRecords.filter((v) => isObj(v) && typeof v.id === 'string')
    : [];
  const artifactRecords = Array.isArray(r.artifactRecords)
    ? r.artifactRecords.filter((a) => isObj(a) && typeof a.id === 'string')
    : [];
  const findings = Array.isArray(r.findings)
    ? r.findings.filter(
        (f) => isObj(f) && typeof f.id === 'string' && typeof f.cveId === 'string' && typeof f.packageName === 'string'
      )
    : [];

  const networkMode: NetworkMode = r.networkMode === 'AIR_GAPPED' ? 'AIR_GAPPED' : 'LIVE_OSV';
  const userRole =
    typeof r.userRole === 'string' && ALLOWED_ROLES.has(r.userRole as UserRole)
      ? (r.userRole as UserRole)
      : 'dev';
  const themeMode =
    typeof r.themeMode === 'string' && ALLOWED_THEMES.has(r.themeMode as ThemeMode)
      ? (r.themeMode as ThemeMode)
      : 'light';
  const intelligenceSource =
    typeof r.intelligenceSource === 'string' &&
    ALLOWED_SOURCES.has(r.intelligenceSource as IntelligenceSource)
      ? (r.intelligenceSource as IntelligenceSource)
      : 'UNIFIED';
  const refreshIntervalMinutes =
    typeof r.refreshIntervalMinutes === 'number' &&
    ALLOWED_INTERVALS.has(r.refreshIntervalMinutes as RefreshIntervalMinutes)
      ? (r.refreshIntervalMinutes as RefreshIntervalMinutes)
      : 5;
  const alertCvssThreshold =
    typeof r.alertCvssThreshold === 'number' &&
    Number.isFinite(r.alertCvssThreshold) &&
    r.alertCvssThreshold >= 0 &&
    r.alertCvssThreshold <= 10
      ? Number(r.alertCvssThreshold.toFixed(1))
      : 8.0;
  const revision =
    typeof r.revision === 'number' && Number.isInteger(r.revision) && r.revision >= 0
      ? r.revision
      : 0;

  return {
    version: WORKSPACE_SCHEMA_VERSION,
    revision,
    exportedAt: typeof r.exportedAt === 'string' ? r.exportedAt : new Date().toISOString(),
    workspaceName:
      typeof r.workspaceName === 'string' && r.workspaceName.trim()
        ? r.workspaceName.slice(0, 120)
        : 'VulnLens Local Workspace',
    networkMode,
    userRole,
    themeMode,
    alertCvssThreshold,
    browserNotificationsEnabled: Boolean(r.browserNotificationsEnabled),
    intelligenceSource,
    refreshIntervalMinutes,
    activeProfileId: typeof r.activeProfileId === 'string' ? r.activeProfileId : 'profile-all',
    customProfiles: Array.isArray(r.customProfiles)
      ? (r.customProfiles.filter((p) => isObj(p) && typeof p.id === 'string') as NonNullable<
          WorkspaceSnapshot['customProfiles']
        >)
      : [],
    policyConfig: isObj(r.policyConfig) ? parsePolicyConfig(r.policyConfig) : undefined,
    agenticProfile: parseAgenticProfileSetting(r.agenticProfile),
    documents: documents as WorkspaceSnapshot['documents'],
    packages: packages as WorkspaceSnapshot['packages'],
    vitRecords: vitRecords as WorkspaceSnapshot['vitRecords'],
    artifactRecords: artifactRecords as WorkspaceSnapshot['artifactRecords'],
    findings: findings as WorkspaceSnapshot['findings'],
    triageNotes: sanitizeTriageNotesMap(r.triageNotes),
    customKevCatalog: isObj(r.customKevCatalog) && Array.isArray(r.customKevCatalog.vulnerabilities)
      ? (r.customKevCatalog as unknown as WorkspaceSnapshot['customKevCatalog'])
      : null,
  };
}

interface CachedOsvRecord {
  cacheKey: string; // `${id}::${modified}`
  id: string;
  modified: string;
  cachedAt: string;
  advisory: OsvAdvisory;
}

export interface CachedRadarSnapshot {
  key: string;
  syncedAt: string;
  items: RadarVulnerability[];
}

let dbPromise: Promise<IDBDatabase> | null = null;

function openDb(): Promise<IDBDatabase> {
  if (dbPromise) return dbPromise;

  dbPromise = new Promise((resolve, reject) => {
    if (typeof indexedDB === 'undefined') {
      dbPromise = null;
      reject(new Error('IndexedDB is unavailable in this browser context.'));
      return;
    }
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_WORKSPACE)) {
        db.createObjectStore(STORE_WORKSPACE, { keyPath: 'key' });
      }
      const osvStore = db.objectStoreNames.contains(STORE_OSV_CACHE)
        ? req.transaction?.objectStore(STORE_OSV_CACHE)
        : db.createObjectStore(STORE_OSV_CACHE, { keyPath: 'cacheKey' });
      if (osvStore && !osvStore.indexNames.contains('by_id')) {
        osvStore.createIndex('by_id', 'id', { unique: false });
      }
      if (osvStore && !osvStore.indexNames.contains('by_cachedAt')) {
        osvStore.createIndex('by_cachedAt', 'cachedAt', { unique: false });
      }
      if (!db.objectStoreNames.contains(STORE_TRIAGE_NOTES)) {
        db.createObjectStore(STORE_TRIAGE_NOTES, { keyPath: 'findingId' });
      }
      if (!db.objectStoreNames.contains(STORE_RADAR_CACHE)) {
        db.createObjectStore(STORE_RADAR_CACHE, { keyPath: 'key' });
      }
      const historyStore = db.objectStoreNames.contains(STORE_SCAN_HISTORY)
        ? req.transaction?.objectStore(STORE_SCAN_HISTORY)
        : db.createObjectStore(STORE_SCAN_HISTORY, { keyPath: 'id' });
      if (historyStore && !historyStore.indexNames.contains('by_recordedAt')) {
        historyStore.createIndex('by_recordedAt', 'recordedAt', { unique: false });
      }
    };
    req.onsuccess = () => {
      const db = req.result;
      // Release handle gracefully if another tab upgrades or deletes the DB
      db.onversionchange = () => {
        db.close();
        dbPromise = null;
      };
      db.onclose = () => {
        dbPromise = null;
      };
      resolve(db);
    };
    req.onerror = () => {
      dbPromise = null;
      reject(req.error ?? new Error('Failed to open IndexedDB'));
    };
    req.onblocked = () => {
      dbPromise = null;
      reject(new Error('IndexedDB open blocked by another active browser tab.'));
    };
  });

  return dbPromise;
}

export async function saveWorkspaceToDb(
  snapshot: WorkspaceSnapshot,
  expectedRevision?: number
): Promise<number> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction([STORE_WORKSPACE, STORE_TRIAGE_NOTES], 'readwrite');
    const wsStore = tx.objectStore(STORE_WORKSPACE);
    const noteStore = tx.objectStore(STORE_TRIAGE_NOTES);
    let nextRevision = (expectedRevision ?? snapshot.revision ?? 0) + 1;
    let conflicted: WorkspaceConflictError | null = null;

    const getReq = wsStore.get('active');
    getReq.onsuccess = () => {
      const existing = getReq.result as { key: string; snapshot?: WorkspaceSnapshot } | undefined;
      const storedRev =
        typeof existing?.snapshot?.revision === 'number' && Number.isInteger(existing.snapshot.revision)
          ? existing.snapshot.revision
          : 0;
      if (expectedRevision !== undefined && storedRev > expectedRevision) {
        conflicted = new WorkspaceConflictError(storedRev);
        tx.abort();
        return;
      }
      nextRevision = Math.max(storedRev, expectedRevision ?? 0) + 1;
      const toStore: WorkspaceSnapshot = {
        ...snapshot,
        version: WORKSPACE_SCHEMA_VERSION,
        revision: nextRevision,
      };
      wsStore.put({ key: 'active', snapshot: toStore });
      Object.values(snapshot.triageNotes || {}).forEach((note) => {
        noteStore.put(note);
      });
    };

    tx.oncomplete = () => resolve(nextRevision);
    tx.onabort = () => reject(conflicted ?? tx.error ?? new Error('Workspace save aborted.'));
    tx.onerror = () => reject(conflicted ?? tx.error ?? new Error('Workspace save failed.'));
  });
}

const CURRENT_SCHEMA_MAJOR = Number(WORKSPACE_SCHEMA_VERSION.split('.')[0]);

/**
 * True when a stored snapshot was written by a NEWER major schema than this build understands
 * (e.g. a newer deploy open in another tab, or after a rollback). Such data must not be
 * migrated "down" and re-saved, because fields this build does not know would be lost.
 */
export function isWorkspaceVersionTooNew(version: unknown): boolean {
  if (typeof version !== 'string') return false;
  const m = /^(\d+)\./.exec(version.trim());
  return m !== null && Number(m[1]) > CURRENT_SCHEMA_MAJOR;
}

export type WorkspaceLoadResult =
  | { readonly status: 'empty' }
  | { readonly status: 'ok'; readonly snapshot: WorkspaceSnapshot }
  | { readonly status: 'too-new'; readonly storedVersion: string }
  | { readonly status: 'error'; readonly reason: string };

/**
 * Loads, migrates and validates the active workspace, reporting WHY nothing was returned.
 *
 * Distinguishes "nothing saved yet" ('empty') from "could not read it" ('error') and from
 * "written by a newer version" ('too-new'), so callers never mistake a failure for an empty
 * workspace and auto-save an empty state over the user's real data.
 */
export async function loadWorkspaceRecordFromDb(): Promise<WorkspaceLoadResult> {
  let record: { key: string; snapshot: unknown } | undefined;
  let notesList: TriageNote[];
  try {
    const db = await openDb();
    [record, notesList] = await new Promise<[typeof record, TriageNote[]]>((resolve, reject) => {
      const tx = db.transaction([STORE_WORKSPACE, STORE_TRIAGE_NOTES], 'readonly');
      const wsReq = tx.objectStore(STORE_WORKSPACE).get('active');
      const notesReq = tx.objectStore(STORE_TRIAGE_NOTES).getAll();
      tx.oncomplete = () =>
        resolve([
          wsReq.result as { key: string; snapshot: unknown } | undefined,
          (notesReq.result as TriageNote[]) || [],
        ]);
      tx.onabort = () => reject(tx.error ?? new Error('Workspace read aborted.'));
      tx.onerror = () => reject(tx.error ?? new Error('Workspace read failed.'));
    });
  } catch (err) {
    return {
      status: 'error',
      reason: err instanceof Error ? err.message : 'Unable to read local workspace storage.',
    };
  }

  if (!record || record.snapshot === undefined || record.snapshot === null) {
    return { status: 'empty' };
  }
  const storedVersion = (record.snapshot as { version?: unknown }).version;
  if (isWorkspaceVersionTooNew(storedVersion)) {
    return { status: 'too-new', storedVersion: String(storedVersion) };
  }
  const migrated = migrateAndValidateWorkspaceSnapshot(record.snapshot);
  if (!migrated) {
    return { status: 'error', reason: 'Stored workspace data is corrupted and could not be validated.' };
  }

  const mergedNotes: Record<string, TriageNote> = { ...migrated.triageNotes };
  for (const n of notesList) {
    if (
      n &&
      typeof n.findingId === 'string' &&
      n.findingId.length > 0 &&
      !FORBIDDEN_KEYS.has(n.findingId)
    ) {
      const sanitizedSingle = sanitizeTriageNotesMap({ [n.findingId]: n });
      if (sanitizedSingle[n.findingId]) {
        mergedNotes[n.findingId] = sanitizedSingle[n.findingId];
      }
    }
  }
  return { status: 'ok', snapshot: { ...migrated, triageNotes: mergedNotes } };
}

/** Convenience wrapper: the validated snapshot, or null when empty / unreadable / too new. */
export async function loadWorkspaceFromDb(): Promise<WorkspaceSnapshot | null> {
  const res = await loadWorkspaceRecordFromDb();
  return res.status === 'ok' ? res.snapshot : null;
}

/** True for storage-full errors across engines (Chromium, Firefox, Safari). */
export function isQuotaExceededError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { name?: unknown; code?: unknown; message?: unknown };
  return (
    e.name === 'QuotaExceededError' ||
    e.name === 'NS_ERROR_DOM_QUOTA_REACHED' ||
    e.code === 22 ||
    e.code === 1014 ||
    (typeof e.message === 'string' && /quota/i.test(e.message))
  );
}

export interface StorageHeadroom {
  readonly usageBytes: number;
  readonly quotaBytes: number;
  /** 0..1, or null when the browser does not report a quota. */
  readonly usedFraction: number | null;
}

/** Reports origin storage usage vs quota (Storage API), without throwing. */
export async function getStorageHeadroom(): Promise<StorageHeadroom | null> {
  try {
    if (typeof navigator === 'undefined' || !navigator.storage?.estimate) return null;
    const est = await navigator.storage.estimate();
    const usageBytes = est.usage ?? 0;
    const quotaBytes = est.quota ?? 0;
    return { usageBytes, quotaBytes, usedFraction: quotaBytes > 0 ? usageBytes / quotaBytes : null };
  } catch {
    return null;
  }
}

/**
 * Asks the browser to exempt this origin's data from eviction under storage pressure.
 * Call only after the user has stored real work (Firefox may show a permission prompt).
 */
export async function requestPersistentStorage(): Promise<boolean> {
  try {
    if (typeof navigator === 'undefined' || !navigator.storage?.persist) return false;
    if (typeof navigator.storage.persisted === 'function' && (await navigator.storage.persisted())) {
      return true;
    }
    return await navigator.storage.persist();
  } catch {
    return false;
  }
}

export async function saveTriageNoteToDb(note: TriageNote): Promise<void> {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_TRIAGE_NOTES, 'readwrite');
    tx.objectStore(STORE_TRIAGE_NOTES).put(note);
    tx.oncomplete = () => resolve();
    // Quota errors abort the transaction; without onabort this promise could hang forever.
    tx.onabort = () => reject(tx.error ?? new Error('Triage note save aborted.'));
    tx.onerror = () => reject(tx.error ?? new Error('Triage note save failed.'));
  });
}

/** Atomically persists a batch of triage notes in a single IndexedDB transaction. */
export async function saveTriageNotesBatchToDb(notes: readonly TriageNote[]): Promise<void> {
  if (notes.length === 0) return;
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_TRIAGE_NOTES, 'readwrite');
    const store = tx.objectStore(STORE_TRIAGE_NOTES);
    for (const note of notes) {
      store.put(note);
    }
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error ?? new Error('Bulk triage save aborted.'));
    tx.onerror = () => reject(tx.error ?? new Error('Bulk triage save failed.'));
  });
}

export async function saveRadarFeedToDb(items: RadarVulnerability[], syncedAt: string): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_RADAR_CACHE, 'readwrite');
      const payload: CachedRadarSnapshot = {
        key: 'latest',
        syncedAt,
        items,
      };
      tx.objectStore(STORE_RADAR_CACHE).put(payload);
      tx.oncomplete = () => resolve();
      // Quota errors abort the transaction; without onabort this promise could hang forever.
      tx.onabort = () => reject(tx.error ?? new Error('Radar cache write aborted.'));
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Non-fatal in private browsing
  }
}

export async function loadRadarFeedFromDb(): Promise<CachedRadarSnapshot | null> {
  try {
    const db = await openDb();
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_RADAR_CACHE, 'readonly');
      const req = tx.objectStore(STORE_RADAR_CACHE).get('latest');
      req.onsuccess = () => resolve((req.result as CachedRadarSnapshot) || null);
      req.onerror = () => reject(req.error);
    });
  } catch {
    return null;
  }
}

export async function getCachedOsvAdvisory(
  id: string,
  modified: string
): Promise<OsvAdvisory | null> {
  try {
    const db = await openDb();
    const cacheKey = `${id}::${modified}`;
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_OSV_CACHE, 'readonly');
      const req = tx.objectStore(STORE_OSV_CACHE).get(cacheKey);
      req.onsuccess = () => {
        const result = req.result as CachedOsvRecord | undefined;
        resolve(result ? { ...result.advisory, source: 'OSV_CACHE' } : null);
      };
      req.onerror = () => reject(req.error);
    });
  } catch {
    return null;
  }
}

export async function putCachedOsvAdvisory(advisory: OsvAdvisory): Promise<void> {
  try {
    const db = await openDb();
    const modified = advisory.modified || 'unknown';
    const record: CachedOsvRecord = {
      cacheKey: `${advisory.id}::${modified}`,
      id: advisory.id,
      modified,
      cachedAt: new Date().toISOString(),
      advisory,
    };
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(STORE_OSV_CACHE, 'readwrite');
      const store = tx.objectStore(STORE_OSV_CACHE);
      store.put(record);
      // Drop superseded copies of the same advisory (older `modified` stamps) in the same
      // transaction; otherwise every upstream edit leaves a stale copy behind forever.
      if (store.indexNames.contains('by_id')) {
        const cursorReq = store.index('by_id').openKeyCursor(IDBKeyRange.only(advisory.id));
        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (!cursor) return;
          if (cursor.primaryKey !== record.cacheKey) {
            store.delete(cursor.primaryKey);
          }
          cursor.continue();
        };
      }
      tx.oncomplete = () => resolve();
      // Quota errors abort the transaction; without onabort this promise could hang forever.
      tx.onabort = () => reject(tx.error ?? new Error('OSV cache write aborted.'));
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    // Non-fatal if browser blocks storage in private mode
  }
}

/**
 * Enforces OSV_CACHE_MAX_ENTRIES by deleting the oldest cached advisories (by cachedAt).
 * Cached advisories are only an accelerator — evicted entries are simply re-fetched
 * from OSV.dev next time — so this is always safe. Returns the number of evicted entries.
 */
export async function pruneOsvCache(maxEntries: number = OSV_CACHE_MAX_ENTRIES): Promise<number> {
  try {
    const db = await openDb();
    return await new Promise<number>((resolve, reject) => {
      const tx = db.transaction(STORE_OSV_CACHE, 'readwrite');
      const store = tx.objectStore(STORE_OSV_CACHE);
      let evicted = 0;
      const countReq = store.count();
      countReq.onsuccess = () => {
        const excess = countReq.result - Math.max(0, maxEntries);
        if (excess <= 0 || !store.indexNames.contains('by_cachedAt')) return;
        const cursorReq = store.index('by_cachedAt').openKeyCursor();
        cursorReq.onsuccess = () => {
          const cursor = cursorReq.result;
          if (!cursor || evicted >= excess) return;
          store.delete(cursor.primaryKey);
          evicted++;
          cursor.continue();
        };
      };
      tx.oncomplete = () => resolve(evicted);
      tx.onabort = () => reject(tx.error ?? new Error('OSV cache prune aborted.'));
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    return 0;
  }
}

export async function getStorageStats(): Promise<{
  osvCachedCount: number;
  triageNotesCount: number;
  radarCachedCount: number;
  estimatedBytes: number;
}> {
  try {
    const db = await openDb();
    const [osvCachedCount, triageNotesCount, radarCachedCount] = await Promise.all([
      new Promise<number>((resolve) => {
        const tx = db.transaction(STORE_OSV_CACHE, 'readonly');
        const req = tx.objectStore(STORE_OSV_CACHE).count();
        req.onsuccess = () => resolve(req.result || 0);
        req.onerror = () => resolve(0);
      }),
      new Promise<number>((resolve) => {
        const tx = db.transaction(STORE_TRIAGE_NOTES, 'readonly');
        const req = tx.objectStore(STORE_TRIAGE_NOTES).count();
        req.onsuccess = () => resolve(req.result || 0);
        req.onerror = () => resolve(0);
      }),
      new Promise<number>((resolve) => {
        const tx = db.transaction(STORE_RADAR_CACHE, 'readonly');
        const req = tx.objectStore(STORE_RADAR_CACHE).get('latest');
        req.onsuccess = () => {
          const snap = req.result as CachedRadarSnapshot | undefined;
          resolve(snap?.items?.length || 0);
        };
        req.onerror = () => resolve(0);
      }),
    ]);

    let estimatedBytes = 0;
    if (navigator.storage && typeof navigator.storage.estimate === 'function') {
      const est = await navigator.storage.estimate();
      estimatedBytes = est.usage || 0;
    }

    return { osvCachedCount, triageNotesCount, radarCachedCount, estimatedBytes };
  } catch {
    return { osvCachedCount: 0, triageNotesCount: 0, radarCachedCount: 0, estimatedBytes: 0 };
  }
}

/** Removes only VulnLens-owned keys so other apps on shared origins (e.g. *.github.io) are never wiped. */
export function clearScopedWebStorage(storage: Pick<Storage, 'length' | 'key' | 'removeItem'>): void {
  const toRemove: string[] = [];
  for (let i = 0; i < storage.length; i++) {
    const k = storage.key(i);
    if (k && k.toLowerCase().startsWith('vulnlens')) {
      toRemove.push(k);
    }
  }
  for (const k of toRemove) {
    storage.removeItem(k);
  }
}

export async function recordScanHistoryToDb(
  entry: ScanHistoryEntry,
  maxEntries: number = SCAN_HISTORY_MAX_ENTRIES
): Promise<void> {
  const db = await openDb();
  const cap = Math.max(1, Math.floor(maxEntries));
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_SCAN_HISTORY, 'readwrite');
    const store = tx.objectStore(STORE_SCAN_HISTORY);
    const idx = store.index('by_recordedAt');

    // Check most recent entry so unchanged consecutive correlations coalesce cleanly
    const latestCursorReq = idx.openCursor(null, 'prev');
    latestCursorReq.onsuccess = () => {
      const latestRaw = latestCursorReq.result?.value;
      const latest = validateScanHistoryEntry(latestRaw);
      if (latest && areScanEntriesEquivalent(latest, entry)) {
        store.put({
          ...entry,
          id: latest.id,
        });
      } else {
        store.put(entry);
      }

      const countReq = store.count();
      countReq.onsuccess = () => {
        const excess = countReq.result - cap;
        if (excess <= 0) return;
        let evicted = 0;
        const pruneReq = idx.openKeyCursor();
        pruneReq.onsuccess = () => {
          const cursor = pruneReq.result;
          if (!cursor || evicted >= excess) return;
          store.delete(cursor.primaryKey);
          evicted++;
          cursor.continue();
        };
      };
    };

    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error ?? new Error('Scan history write aborted.'));
    tx.onerror = () => reject(tx.error ?? new Error('Scan history write failed.'));
  });
}

export async function loadScanHistoryFromDb(
  limit: number = SCAN_HISTORY_MAX_ENTRIES
): Promise<ScanHistoryEntry[]> {
  try {
    const db = await openDb();
    const cap = Math.max(1, Math.floor(limit));
    return await new Promise<ScanHistoryEntry[]>((resolve, reject) => {
      const tx = db.transaction(STORE_SCAN_HISTORY, 'readonly');
      const store = tx.objectStore(STORE_SCAN_HISTORY);
      const out: ScanHistoryEntry[] = [];
      const cursorReq = store.index('by_recordedAt').openCursor(null, 'prev');
      cursorReq.onsuccess = () => {
        const cursor = cursorReq.result;
        if (!cursor || out.length >= cap) return;
        const valid = validateScanHistoryEntry(cursor.value);
        if (valid) out.push(valid);
        cursor.continue();
      };
      tx.oncomplete = () => resolve(out);
      tx.onabort = () => reject(tx.error ?? new Error('Scan history read aborted.'));
      tx.onerror = () => reject(tx.error ?? new Error('Scan history read failed.'));
    });
  } catch {
    return [];
  }
}

export async function wipeAllLocalStorage(): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(
        [
          STORE_WORKSPACE,
          STORE_OSV_CACHE,
          STORE_TRIAGE_NOTES,
          STORE_RADAR_CACHE,
          STORE_SCAN_HISTORY,
        ],
        'readwrite'
      );
      tx.objectStore(STORE_WORKSPACE).clear();
      tx.objectStore(STORE_OSV_CACHE).clear();
      tx.objectStore(STORE_TRIAGE_NOTES).clear();
      tx.objectStore(STORE_RADAR_CACHE).clear();
      tx.objectStore(STORE_SCAN_HISTORY).clear();
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error ?? new Error('Storage wipe aborted.'));
      tx.onerror = () => reject(tx.error);
    });
  } catch {
    if (dbPromise) {
      try {
        const staleDb = await dbPromise;
        staleDb.close();
      } catch {
        // ignore close errors on rejected promise
      }
      dbPromise = null;
    }
    if (typeof indexedDB !== 'undefined') {
      indexedDB.deleteDatabase(DB_NAME);
    }
  }
  try {
    if (typeof window !== 'undefined') {
      clearScopedWebStorage(window.localStorage);
      clearScopedWebStorage(window.sessionStorage);
    }
  } catch {
    // ignore storage errors
  }
}
