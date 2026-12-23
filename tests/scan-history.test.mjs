import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  loadScanHistoryFromDb,
  recordScanHistoryToDb,
  wipeAllLocalStorage,
} from '@/src/lib/indexeddb';
import {
  areScanEntriesEquivalent,
  buildScanHistoryEntry,
  diffScanPosture,
  findExpiringWaivers,
  validateScanHistoryEntry,
} from '@/src/lib/scan-history';

function makeFinding(id, cveId, packageName, severity = 'CRITICAL', cvssScore = 9.8, hasKev = false) {
  return {
    id,
    advisoryId: cveId,
    cveId,
    aliases: [cveId],
    title: `${cveId} in ${packageName}`,
    summary: 'test summary',
    ecosystem: 'npm',
    packageName,
    currentVersion: '1.0.0',
    fixedVersion: '2.0.0',
    severity,
    cvssScore,
    epssScore: 0.5,
    kevEntry: hasKev ? { cveID: cveId, vendorProject: 'x', product: packageName } : undefined,
    cweIds: ['CWE-79'],
    owaspCategory: 'A03:2021-Injection',
    sourceFiles: ['package-lock.json'],
    sources: ['OSV'],
    references: [],
  };
}

test('buildScanHistoryEntry and diffScanPosture compute new, fixed, and persistent CVE deltas accurately', () => {
  const f1 = makeFinding('f1', 'CVE-2021-44228', 'log4j-core', 'CRITICAL', 10.0, true);
  const f2 = makeFinding('f2', 'CVE-2021-23337', 'lodash', 'HIGH', 7.2, false);
  const f3 = makeFinding('f3', 'CVE-2024-29041', 'express', 'MEDIUM', 6.1, false);

  const baseline = buildScanHistoryEntry({
    findings: [f1, f2],
    triageNotes: {
      f2: { findingId: 'f2', status: 'MITIGATED', note: 'patched', updatedAt: '2026-12-01T00:00:00Z' },
    },
    documentCount: 2,
    packageCount: 25,
    label: 'Sprint 11',
    nowMs: 1_700_000_000_000,
  });

  assert.equal(baseline.totalFindings, 2);
  assert.equal(baseline.criticalCount, 1);
  assert.equal(baseline.highCount, 1);
  assert.equal(baseline.kevCount, 1);
  assert.equal(baseline.openCount, 1);
  assert.equal(baseline.mitigatedCount, 1);

  const noBaselineDiff = diffScanPosture(null, baseline);
  assert.equal(noBaselineDiff.hasBaseline, false);
  assert.equal(noBaselineDiff.persistentCount, 2);

  // Next scan: f1 fixed, f2 persists, f3 newly introduced
  const current = buildScanHistoryEntry({
    findings: [f2, f3],
    documentCount: 2,
    packageCount: 26,
    label: 'Sprint 12',
    nowMs: 1_700_086_400_000,
  });

  const diff = diffScanPosture(baseline, current);
  assert.equal(diff.hasBaseline, true);
  assert.deepEqual(
    diff.newFindings.map((x) => x.cveId),
    ['CVE-2024-29041']
  );
  assert.deepEqual(
    diff.fixedFindings.map((x) => x.cveId),
    ['CVE-2021-44228']
  );
  assert.equal(diff.persistentCount, 1);
  assert.equal(diff.netDelta, 0);
  assert.equal(diff.criticalDelta, -1);
  assert.equal(diff.kevDelta, -1);
});

test('findExpiringWaivers classifies expired and expiring-within-window waivers', () => {
  const nowMs = Date.parse('2026-12-23T12:00:00Z');
  const findings = [
    makeFinding('f-exp', 'CVE-2022-0001', 'pkg-expired'),
    makeFinding('f-soon', 'CVE-2022-0002', 'pkg-soon'),
    makeFinding('f-far', 'CVE-2022-0003', 'pkg-far'),
    makeFinding('f-open', 'CVE-2022-0004', 'pkg-open'),
  ];
  const notes = {
    'f-exp': {
      findingId: 'f-exp',
      status: 'ACCEPTED_RISK',
      note: 'old waiver',
      waiverExpiresAt: '2026-12-15',
      updatedAt: '2026-12-01T00:00:00Z',
    },
    'f-soon': {
      findingId: 'f-soon',
      status: 'ACCEPTED_RISK',
      note: 'expiring soon',
      waiverExpiresAt: '2026-12-30',
      updatedAt: '2026-12-01T00:00:00Z',
    },
    'f-far': {
      findingId: 'f-far',
      status: 'MITIGATED',
      note: 'far future',
      waiverExpiresAt: '2027-06-01',
      updatedAt: '2026-12-01T00:00:00Z',
    },
    'f-open': {
      findingId: 'f-open',
      status: 'OPEN',
      note: 'not waived',
      waiverExpiresAt: '2026-12-10',
      updatedAt: '2026-12-01T00:00:00Z',
    },
  };

  const summary = findExpiringWaivers(findings, notes, 14, nowMs);
  assert.deepEqual(
    summary.expired.map((w) => w.cveId),
    ['CVE-2022-0001']
  );
  assert.deepEqual(
    summary.expiringSoon.map((w) => w.cveId),
    ['CVE-2022-0002']
  );
});

test('IndexedDB v4 scan_history coalesces unchanged consecutive snapshots, prunes to maxEntries, and wipes cleanly', async () => {
  await wipeAllLocalStorage();

  const fA = makeFinding('fa', 'CVE-2021-23337', 'lodash');
  const snap1 = buildScanHistoryEntry({
    findings: [fA],
    documentCount: 1,
    packageCount: 5,
    label: 'Scan 1',
    nowMs: 1_000,
  });
  const snap1Duplicate = buildScanHistoryEntry({
    findings: [fA],
    documentCount: 1,
    packageCount: 5,
    label: 'Scan 1 repeat',
    nowMs: 2_000,
  });

  assert.equal(areScanEntriesEquivalent(snap1, snap1Duplicate), true);

  await recordScanHistoryToDb(snap1, 4);
  await recordScanHistoryToDb(snap1Duplicate, 4);

  let stored = await loadScanHistoryFromDb();
  assert.equal(stored.length, 1, 'Equivalent consecutive snapshots should coalesce into 1 row');
  assert.equal(stored[0].recordedAt, 2_000);

  // Insert 5 distinct posture snapshots with maxEntries = 4; oldest must be pruned
  for (let i = 1; i <= 5; i++) {
    const entry = buildScanHistoryEntry({
      findings: [makeFinding(`f-${i}`, `CVE-2026-000${i}`, `pkg-${i}`)],
      documentCount: 1,
      packageCount: i,
      label: `Distinct ${i}`,
      nowMs: 10_000 + i * 1_000,
    });
    await recordScanHistoryToDb(entry, 4);
  }

  stored = await loadScanHistoryFromDb();
  assert.equal(stored.length, 4);
  assert.deepEqual(
    stored.map((s) => s.label),
    ['Distinct 5', 'Distinct 4', 'Distinct 3', 'Distinct 2']
  );

  assert.equal(validateScanHistoryEntry(null), null);
  assert.equal(validateScanHistoryEntry({ id: 'bad' }), null);

  await wipeAllLocalStorage();
  assert.deepEqual(await loadScanHistoryFromDb(), []);
});
