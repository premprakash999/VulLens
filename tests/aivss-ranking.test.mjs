import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { agenticRiskScore, isRaisedByAgenticContext, resolveAgenticProfile } from '@/src/lib/aivss';
import { buildExecutiveSecurityReport } from '@/src/lib/executive-report';

const V31_MEDIUM = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';

function finding(overrides) {
  return {
    id: 'f',
    cveId: 'CVE-2026-0001',
    advisoryId: 'GHSA-0000-0000-0000',
    packageName: 'pkg',
    ecosystem: 'PyPI',
    scope: 'runtime',
    severity: 'MEDIUM',
    cvssScore: 6.1,
    cvssVector: V31_MEDIUM,
    cvssSource: 'CVSS_VECTOR',
    lifecycleState: 'PREDICTED_EARLY',
    manifestVersion: '1.0.0',
    fixedVersion: '1.0.1',
    manifestSource: 'requirements.txt',
    title: 't',
    summary: 's',
    owaspCategory: 'A03:2025',
    owaspName: 'Software Supply Chain Failures',
    owaspAsvs: 'ASVS V14.2',
    cweIds: [],
    aliases: [],
    fixEffort: 'LOW',
    ...overrides,
  };
}

const profile = (vector) => resolveAgenticProfile(vector);
const A2 = 'AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W';
const A0 = 'AIVSS:1.0/LC:N/CP:N/AP:N/RH:N/ES:N';
const UNKNOWN = 'AIVSS:1.0/LC:X/CP:X/AP:X/RH:X/ES:X';

describe('agenticRiskScore', () => {
  it('is the CVSS score without a profile', () => {
    assert.equal(agenticRiskScore(finding({}), null), 6.1);
  });

  it('is the higher of CVSS and AIVSS with a profile', () => {
    assert.equal(agenticRiskScore(finding({}), profile(A2)), 8.9);
    assert.equal(agenticRiskScore(finding({}), profile(A0)), 6.1);
  });

  it('counts a provisional AIVSS at its upper bound', () => {
    assert.equal(agenticRiskScore(finding({}), profile(UNKNOWN)), 8.9);
  });

  it('ignores the profile for dev-only dependencies', () => {
    assert.equal(agenticRiskScore(finding({ scope: 'dev' }), profile(A2)), 6.1);
  });
});

describe('isRaisedByAgenticContext', () => {
  it('is true only when the profile lifts (or could lift) AIVSS above CVSS', () => {
    assert.equal(isRaisedByAgenticContext(finding({}), profile(A2)), true);
    assert.equal(isRaisedByAgenticContext(finding({}), profile(UNKNOWN)), true);
    assert.equal(isRaisedByAgenticContext(finding({}), profile(A0)), false);
  });

  it('is false without a profile and for dev-only dependencies', () => {
    assert.equal(isRaisedByAgenticContext(finding({}), null), false);
    assert.equal(isRaisedByAgenticContext(finding({ scope: 'dev' }), profile(A2)), false);
  });

  it('is false when AIVSS equals CVSS (Critical 10.0 stays 10.0)', () => {
    const critical = finding({ cvssScore: 10, severity: 'CRITICAL', cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' });
    assert.equal(isRaisedByAgenticContext(critical, profile(A2)), false);
  });
});

describe('executive report ranking', () => {
  // A runtime Medium in the agent, and a dev-only High that does not ship with it.
  const agentBug = finding({ id: 'agent', cveId: 'CVE-2026-1111', packageName: 'langchain-core' });
  const devBug = finding({
    id: 'dev',
    cveId: 'CVE-2026-2222',
    packageName: 'pytest-plugin',
    scope: 'dev',
    severity: 'HIGH',
    cvssScore: 8.0,
    cvssVector: undefined,
    cvssSource: 'OSV_SCORE',
  });
  const input = (agenticProfile) => ({
    userRole: 'seceng',
    networkMode: 'AIR_GAPPED',
    intelligenceSource: 'UNIFIED',
    alertCvssThreshold: 8,
    packages: [],
    findings: [devBug, agentBug],
    radarItems: [],
    radarLastSyncedAt: null,
    radarStatuses: [],
    triageNotes: {},
    agenticProfile,
  });
  const queue = (agenticProfile) => buildExecutiveSecurityReport(input(agenticProfile)).prioritizedRemediationQueue;

  it('ranks by CVSS without a profile, with no AIVSS columns filled', () => {
    const q = queue(null);
    assert.deepEqual(q.map((r) => r.cveId), ['CVE-2026-2222', 'CVE-2026-1111']);
    assert.deepEqual(q.map((r) => r.aivssScore), [null, null]);
  });

  it('moves the agent bug up when its AIVSS (8.9) beats the dev bug CVSS (8.0)', () => {
    const q = queue({ vector: A2, updatedAt: '2026-12-29T00:00:00.000Z' });
    assert.deepEqual(q.map((r) => r.cveId), ['CVE-2026-1111', 'CVE-2026-2222']);
    assert.deepEqual(q.map((r) => r.rank), [1, 2]);
    assert.equal(q[0].aivssScore, '8.9');
    assert.equal(q[0].aivssEffectClass, 'A2');
    assert.equal(q[1].aivssScore, null, 'dev-only dependencies get no AIVSS');
  });

  it('shows a provisional range and ranks on its upper bound', () => {
    const q = queue({ vector: UNKNOWN, updatedAt: '2026-12-29T00:00:00.000Z' });
    assert.equal(q[0].cveId, 'CVE-2026-1111');
    assert.equal(q[0].aivssScore, '6.1-8.9');
  });

  it('keeps KEV findings first, whatever their AIVSS', () => {
    const kevBug = finding({ id: 'kev', cveId: 'CVE-2026-3333', cvssScore: 4.0, severity: 'MEDIUM', kevEntry: { cveID: 'CVE-2026-3333' } });
    const report = buildExecutiveSecurityReport({
      ...input({ vector: A2, updatedAt: '2026-12-29T00:00:00.000Z' }),
      findings: [agentBug, kevBug],
    });
    assert.equal(report.prioritizedRemediationQueue[0].cveId, 'CVE-2026-3333');
  });
});
