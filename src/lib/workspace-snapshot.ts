import { WORKSPACE_SCHEMA_VERSION } from '@/src/lib/indexeddb';
import type { WorkspaceSnapshot } from '@/src/types/vulnlens';

/** The live workspace fields that are persisted to IndexedDB and included in exports. */
export type WorkspaceSnapshotState = Pick<
  WorkspaceSnapshot,
  | 'networkMode'
  | 'userRole'
  | 'themeMode'
  | 'alertCvssThreshold'
  | 'browserNotificationsEnabled'
  | 'intelligenceSource'
  | 'refreshIntervalMinutes'
  | 'activeProfileId'
  | 'customProfiles'
  | 'policyConfig'
  | 'agenticProfile'
  | 'documents'
  | 'packages'
  | 'vitRecords'
  | 'artifactRecords'
  | 'findings'
  | 'triageNotes'
  | 'customKevCatalog'
>;

/**
 * Builds the snapshot written to IndexedDB (with `revision`) and the one exported as JSON
 * (without it). Field order matches the previously inlined objects, so exported files are
 * byte-for-byte unchanged apart from the timestamp.
 */
export function buildWorkspaceSnapshot(
  state: WorkspaceSnapshotState,
  revision?: number
): WorkspaceSnapshot {
  return {
    version: WORKSPACE_SCHEMA_VERSION,
    ...(revision !== undefined ? { revision } : {}),
    exportedAt: new Date().toISOString(),
    workspaceName: 'VulnLens Local Workspace',
    networkMode: state.networkMode,
    userRole: state.userRole,
    themeMode: state.themeMode,
    alertCvssThreshold: state.alertCvssThreshold,
    browserNotificationsEnabled: state.browserNotificationsEnabled,
    intelligenceSource: state.intelligenceSource,
    refreshIntervalMinutes: state.refreshIntervalMinutes,
    activeProfileId: state.activeProfileId,
    customProfiles: state.customProfiles,
    policyConfig: state.policyConfig,
    agenticProfile: state.agenticProfile,
    documents: state.documents,
    packages: state.packages,
    vitRecords: state.vitRecords,
    artifactRecords: state.artifactRecords,
    findings: state.findings,
    triageNotes: state.triageNotes,
    customKevCatalog: state.customKevCatalog,
  };
}
