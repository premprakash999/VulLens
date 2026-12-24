import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { DEFAULT_POLICY } from '@/src/lib/policy-engine';
import {
  mergeWorkspaceSettings,
  resolveSnapshotSettings,
  WORKSPACE_SETTING_KEYS,
} from '@/src/lib/workspace-merge';

const BASE = {
  networkMode: 'LIVE_OSV',
  userRole: 'dev',
  themeMode: 'light',
  alertCvssThreshold: 8,
  browserNotificationsEnabled: false,
  intelligenceSource: 'UNIFIED',
  refreshIntervalMinutes: 5,
  activeProfileId: 'profile-all',
  customProfiles: [],
  policyConfig: DEFAULT_POLICY,
  agenticProfile: null,
};

function snapshotWith(settings) {
  return {
    version: '3',
    revision: 4,
    exportedAt: '2026-01-01T00:00:00.000Z',
    workspaceName: 'VulnLens Local Workspace',
    documents: [],
    packages: [],
    vitRecords: [],
    artifactRecords: [],
    findings: [],
    triageNotes: {},
    ...settings,
  };
}

describe('mergeWorkspaceSettings (cross-tab settings merge)', () => {
  it('takes every remote setting when this tab changed nothing', () => {
    const remote = { ...BASE, themeMode: 'dark', networkMode: 'AIR_GAPPED' };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, { ...BASE }, remote);
    assert.deepEqual(settings, remote);
    assert.deepEqual(keptLocal, []);
  });

  it('keeps a setting this tab changed whose save had not landed (the lost-toggle race)', () => {
    // Tab B switched to dark; tab A meanwhile saved scan results with the old (light) settings.
    const local = { ...BASE, themeMode: 'dark' };
    const remote = { ...BASE };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, remote);
    assert.equal(settings.themeMode, 'dark');
    assert.deepEqual(keptLocal, ['themeMode']);
  });

  it('combines a local change with a different remote change', () => {
    const local = { ...BASE, themeMode: 'dark' };
    const remote = { ...BASE, networkMode: 'AIR_GAPPED' };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, remote);
    assert.equal(settings.themeMode, 'dark');
    assert.equal(settings.networkMode, 'AIR_GAPPED');
    assert.deepEqual(keptLocal, ['themeMode']);
  });

  it('lets this tab’s newer edit win when both tabs changed the same setting', () => {
    const local = { ...BASE, alertCvssThreshold: 9 };
    const remote = { ...BASE, alertCvssThreshold: 7 };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, remote);
    assert.equal(settings.alertCvssThreshold, 9);
    assert.deepEqual(keptLocal, ['alertCvssThreshold']);
  });

  it('needs no re-save when both tabs made the same change', () => {
    const local = { ...BASE, themeMode: 'dark' };
    const remote = { ...BASE, themeMode: 'dark' };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, remote);
    assert.equal(settings.themeMode, 'dark');
    assert.deepEqual(keptLocal, []);
  });

  it('compares profiles and policy by value, whatever their key order', () => {
    const reordered = Object.fromEntries(Object.entries(DEFAULT_POLICY).reverse());
    const local = { ...BASE, policyConfig: reordered, customProfiles: [] };
    const remote = { ...BASE, policyConfig: { ...DEFAULT_POLICY, maxCvssThreshold: 6 } };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, remote);
    assert.equal(settings.policyConfig.maxCvssThreshold, 6);
    assert.deepEqual(keptLocal, []);
  });

  it('keeps a locally created custom profile', () => {
    const profile = { id: 'custom-1', name: 'Mine', ecosystems: ['npm'], description: '' };
    const local = { ...BASE, customProfiles: [profile], activeProfileId: 'custom-1' };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, { ...BASE });
    assert.deepEqual(settings.customProfiles, [profile]);
    assert.equal(settings.activeProfileId, 'custom-1');
    assert.deepEqual(keptLocal, ['activeProfileId', 'customProfiles']);
  });

  it('does not modify its inputs', () => {
    const local = { ...BASE, themeMode: 'dark' };
    const remote = { ...BASE, networkMode: 'AIR_GAPPED' };
    mergeWorkspaceSettings(BASE, local, remote);
    assert.equal(remote.themeMode, 'light');
    assert.equal(local.networkMode, 'LIVE_OSV');
  });
});

describe('resolveSnapshotSettings', () => {
  it('reads every setting from a complete snapshot', () => {
    const wanted = { ...BASE, themeMode: 'dark', userRole: 'seceng', refreshIntervalMinutes: 0 };
    assert.deepEqual(resolveSnapshotSettings(snapshotWith(wanted), BASE), wanted);
  });

  it('keeps current values for optional settings an older snapshot leaves out', () => {
    const current = { ...BASE, themeMode: 'dark', alertCvssThreshold: 9 };
    const resolved = resolveSnapshotSettings(snapshotWith({ networkMode: 'AIR_GAPPED' }), current);
    assert.equal(resolved.networkMode, 'AIR_GAPPED');
    assert.equal(resolved.themeMode, 'dark');
    assert.equal(resolved.alertCvssThreshold, 9);
    assert.equal(resolved.activeProfileId, 'profile-all');
    assert.deepEqual(resolved.customProfiles, []);
    assert.deepEqual(resolved.policyConfig, DEFAULT_POLICY);
  });

  it('validates a stored policy instead of trusting it', () => {
    const resolved = resolveSnapshotSettings(
      snapshotWith({ networkMode: 'LIVE_OSV', policyConfig: { maxCvssThreshold: 99 } }),
      BASE
    );
    assert.equal(resolved.policyConfig.maxCvssThreshold, 10);
  });

  it('validates a stored agentic profile and treats a missing one as not set', () => {
    const valid = { vector: 'AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W', updatedAt: '2026-12-24T10:00:00.000Z' };
    assert.deepEqual(resolveSnapshotSettings(snapshotWith({ ...BASE, agenticProfile: valid }), BASE).agenticProfile, valid);
    assert.equal(
      resolveSnapshotSettings(snapshotWith({ ...BASE, agenticProfile: { vector: 'bad' } }), BASE).agenticProfile,
      null
    );
    const current = { ...BASE, agenticProfile: valid };
    assert.equal(resolveSnapshotSettings(snapshotWith({ networkMode: 'LIVE_OSV' }), current).agenticProfile, null);
  });

  it('keeps an agentic profile edit made in this tab while another tab saves', () => {
    const local = { ...BASE, agenticProfile: { vector: 'AIVSS:1.0/LC:D/CP:X/AP:X/RH:X/ES:X', updatedAt: '2026-12-24T11:00:00.000Z' } };
    const remote = { ...BASE, themeMode: 'dark' };
    const { settings, keptLocal } = mergeWorkspaceSettings(BASE, local, remote);
    assert.deepEqual(settings.agenticProfile, local.agenticProfile);
    assert.equal(settings.themeMode, 'dark');
    assert.deepEqual(keptLocal, ['agenticProfile']);
  });

  it('covers every persisted setting key', () => {
    assert.deepEqual(Object.keys(resolveSnapshotSettings(snapshotWith(BASE), BASE)).sort(), [
      ...WORKSPACE_SETTING_KEYS,
    ].sort());
  });
});
