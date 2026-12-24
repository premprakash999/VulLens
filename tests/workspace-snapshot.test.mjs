import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { WORKSPACE_SCHEMA_VERSION } from '@/src/lib/indexeddb';
import { buildWorkspaceSnapshot } from '@/src/lib/workspace-snapshot';

const STATE = {
  networkMode: 'AIR_GAPPED',
  userRole: 'seceng',
  themeMode: 'dark',
  alertCvssThreshold: 7.5,
  browserNotificationsEnabled: true,
  intelligenceSource: 'NVD',
  refreshIntervalMinutes: 15,
  activeProfileId: 'profile-all',
  customProfiles: [],
  policyConfig: undefined,
  agenticProfile: null,
  documents: [{ id: 'doc-1' }],
  packages: [],
  vitRecords: [],
  artifactRecords: [],
  findings: [],
  triageNotes: {},
  customKevCatalog: null,
};

const FIELD_ORDER = [
  'version',
  'exportedAt',
  'workspaceName',
  'networkMode',
  'userRole',
  'themeMode',
  'alertCvssThreshold',
  'browserNotificationsEnabled',
  'intelligenceSource',
  'refreshIntervalMinutes',
  'activeProfileId',
  'customProfiles',
  'policyConfig',
  'agenticProfile',
  'documents',
  'packages',
  'vitRecords',
  'artifactRecords',
  'findings',
  'triageNotes',
  'customKevCatalog',
];

describe('buildWorkspaceSnapshot', () => {
  it('export form: fixed field order, no revision, current schema version', () => {
    const snap = buildWorkspaceSnapshot(STATE);
    assert.deepEqual(Object.keys(snap), FIELD_ORDER);
    assert.equal(snap.version, WORKSPACE_SCHEMA_VERSION);
    assert.equal(snap.workspaceName, 'VulnLens Local Workspace');
    assert.ok(!Number.isNaN(Date.parse(snap.exportedAt)));
    assert.equal('revision' in snap, false);
  });

  it('persisted form: includes revision (even 0) right after version', () => {
    const snap = buildWorkspaceSnapshot(STATE, 0);
    assert.deepEqual(Object.keys(snap), ['version', 'revision', ...FIELD_ORDER.slice(1)]);
    assert.equal(snap.revision, 0);
  });

  it('copies state values by reference and ignores unknown fields', () => {
    const snap = buildWorkspaceSnapshot({ ...STATE, somethingElse: 1 }, 3);
    assert.equal(snap.documents, STATE.documents);
    assert.equal(snap.networkMode, 'AIR_GAPPED');
    assert.equal('somethingElse' in snap, false);
  });
});
