import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { assessRepoFinding, gatingAivssScore, resolveAgenticProfile } from '@/src/lib/aivss';
import { buildCycloneDxSbomVexPayload, buildFindingsCsvString, buildSarifReportPayload } from '@/src/lib/exporters';
import { DEFAULT_POLICY, evaluatePolicy } from '@/src/lib/policy-engine';

const FINDING = {
  id: 'f-runtime',
  cveId: 'CVE-2026-11111',
  advisoryId: 'GHSA-aaaa-bbbb-cccc',
  packageName: 'langchain-core',
  ecosystem: 'PyPI',
  scope: 'runtime',
  severity: 'MEDIUM',
  cvssScore: 6.1,
  cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',
  cvssSource: 'CVSS_VECTOR',
  lifecycleState: 'PREDICTED_EARLY',
  manifestVersion: '0.2.0',
  fixedVersion: '0.3.1',
  manifestSource: 'requirements.txt',
  title: 'Prompt injection',
  summary: 'Untrusted input can alter tool calls.',
  owaspCategory: 'A03:2025',
  owaspName: 'Software Supply Chain Failures',
  owaspAsvs: 'ASVS V14.2',
  cweIds: [],
  aliases: [],
};
const DEV_FINDING = { ...FINDING, id: 'f-dev', cveId: 'CVE-2026-22222', packageName: 'pytest-langchain', scope: 'dev' };

const setting = (vector) => ({ vector, updatedAt: '2026-12-29T00:00:00.000Z' });
const ALL_UNKNOWN = setting('AIVSS:1.0/LC:X/CP:X/AP:X/RH:X/ES:X');
const A2 = setting('AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W');
const A0 = setting('AIVSS:1.0/LC:N/CP:N/AP:N/RH:N/ES:N');

const GATE = {
  ...DEFAULT_POLICY,
  maxCvssThreshold: 10,
  maxAivssThreshold: 8.0,
  failOnCisaKev: false,
  blockOnSlaOverdue: false,
  ignoreDevDependencies: false,
};
const gate = (findings, profile) => evaluatePolicy(findings, {}, GATE, '2026-12-29', profile);

describe('gatingAivssScore', () => {
  it('uses the observed score for firm results and the upper bound for provisional ones', () => {
    assert.equal(gatingAivssScore({ provisional: false, aivss: 7.5, aivssMax: 7.5 }), 7.5);
    assert.equal(gatingAivssScore({ provisional: true, aivss: 6.1, aivssMax: 8.9 }), 8.9);
  });
});

describe('assessRepoFinding', () => {
  it('scores runtime findings and leaves dev-only dependencies unscored', () => {
    const profile = resolveAgenticProfile(A2);
    assert.equal(assessRepoFinding(FINDING, profile)?.aivss, 8.9);
    assert.equal(assessRepoFinding(DEV_FINDING, profile), null);
  });

  it('returns null without a profile', () => {
    assert.equal(assessRepoFinding(FINDING, null), null);
  });

  it('treats a finding with no scope as runtime', () => {
    const { scope: _scope, ...unscoped } = FINDING;
    assert.equal(assessRepoFinding(unscoped, resolveAgenticProfile(A2))?.aivss, 8.9);
  });
});

describe('AIVSS policy gate', () => {
  it('fails a provisional result whose upper bound reaches the threshold (never passes on the observed class)', () => {
    // All "not sure": observed 6.1, range 6.1-8.9. The old gate compared 6.1 and passed.
    const result = gate([FINDING], ALL_UNKNOWN);
    assert.equal(result.status, 'FAIL');
    const violation = result.violations.find((v) => v.rule === 'AIVSS_THRESHOLD');
    assert.ok(violation);
    assert.match(violation.reason, /up to 8\.9/);
    assert.match(violation.reason, /provisional 6\.1–8\.9/);
  });

  it('passes once the profile is answered and the confirmed score is below the threshold', () => {
    assert.equal(gate([FINDING], A0).status, 'PASS');
  });

  it('fails a firm result at or above the threshold', () => {
    const result = gate([FINDING], A2);
    assert.equal(result.status, 'FAIL');
    assert.match(result.violations[0].reason, /^AIVSS 8\.9 ≥ 8/);
  });

  it('does not apply the AIVSS gate to dev-only dependencies', () => {
    const result = gate([DEV_FINDING], A2);
    assert.equal(result.violations.some((v) => v.rule === 'AIVSS_THRESHOLD'), false);
  });
});

describe('exports leave dev-only dependencies without AIVSS', () => {
  it('CSV has an empty AIVSS cell for the dev finding', () => {
    const [header, ...rows] = buildFindingsCsvString([FINDING, DEV_FINDING], {}, A2).trim().split('\n');
    const col = header.split(',').findIndex((h) => h.replace(/"/g, '') === 'AIVSS');
    assert.ok(col >= 0);
    const cell = (row) => row.split(',')[col].replace(/"/g, '');
    assert.equal(cell(rows.find((r) => r.includes('CVE-2026-11111'))), '8.9');
    assert.equal(cell(rows.find((r) => r.includes('CVE-2026-22222'))), '');
  });

  it('SARIF and VEX carry AIVSS only for the runtime finding', () => {
    const sarif = buildSarifReportPayload([FINDING, DEV_FINDING], {}, A2);
    const props = sarif.runs[0].results.map((r) => r.properties ?? {});
    assert.equal(props.filter((p) => 'aivssScore' in p).length, 1);

    const vex = buildCycloneDxSbomVexPayload([], [FINDING, DEV_FINDING], {}, A2);
    const aivssRatings = vex.vulnerabilities.map(
      (v) => v.ratings.filter((r) => r.source?.name === 'OWASP AIVSS v1.0').length
    );
    assert.deepEqual(aivssRatings.sort(), [0, 1]);
  });
});
