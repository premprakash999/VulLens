import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  AGENTIC_METRICS,
  ASI_TOP_10,
  UNKNOWN_AGENTIC_PROFILE,
  aivssLookup,
  assessFinding,
  effectClass,
  effectClassRange,
  explainEffectClass,
  parseAivssVector,
  resolveCvssBasis,
  scoreBand,
  toAivssVector,
  upliftRange,
} from '@/src/lib/aivss';
import { calculateCvssBaseScore } from '@/src/lib/cvss';
import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { packageKey } from '@/src/lib/osv-client';

const profile = (vector) => {
  const parsed = parseAivssVector(vector);
  assert.equal(parsed.ok, true, parsed.error);
  return parsed.profile;
};

describe('AIVSS: official examples', () => {
  // The ten ASI examples published with the OWASP AIVSS v1.0 reference calculator
  // (calculator-source/examples/asi-top10-summary.json, Apache-2.0): CVSS v4.0 vector, AIVSS
  // vector, and the calculator's cvss_score, Effect Class, AIVSS, band and Agentic Uplift U.
  const EXAMPLES = [
    ['ASI01', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P', 'AIVSS:1.0/LC:D/CP:S/AP:C/RH:N/ES:M', 9.2, 'A1', 9.7, 'Critical', 5],
    ['ASI02', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P', 'AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:M', 8.3, 'A1', 8.7, 'High', 5],
    ['ASI03', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A', 'AIVSS:1.0/LC:M/CP:N/AP:N/RH:N/ES:M', 9.4, 'A0', 9.4, 'Critical', 1],
    ['ASI04', 'CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P', 'AIVSS:1.0/LC:I/CP:N/AP:N/RH:N/ES:W', 8.8, 'A1', 8.8, 'High', 6],
    ['ASI05', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P', 'AIVSS:1.0/LC:D/CP:N/AP:N/RH:P/ES:M', 8.9, 'A1', 8.9, 'High', 5],
    ['ASI06', 'CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P', 'AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W', 7.8, 'A2', 9.5, 'Critical', 9],
    ['ASI07', 'CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N/E:P', 'AIVSS:1.0/LC:I/CP:S/AP:L/RH:N/ES:W', 7.1, 'A2', 9.5, 'Critical', 9],
    ['ASI08', 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:H/SI:H/SA:L/E:P', 'AIVSS:1.0/LC:I/CP:S/AP:L/RH:P/ES:W', 7.9, 'A2', 9.5, 'Critical', 9],
    ['ASI09', 'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N/E:P', 'AIVSS:1.0/LC:D/CP:N/AP:C/RH:D/ES:N', 5.7, 'A2', 8.9, 'High', 8],
    ['ASI10', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A', 'AIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W', 9.4, 'A2', 10.0, 'Critical', 10],
  ];

  for (const [asi, cvssVector, aivssVector, cvss, cls, aivss, band, u] of EXAMPLES) {
    it(`${asi} ${ASI_TOP_10[asi]}: CVSS ${cvss} -> AIVSS ${aivss}`, () => {
      const score = calculateCvssBaseScore(cvssVector)?.score;
      assert.equal(score, cvss);
      const p = profile(aivssVector);
      assert.equal(effectClass(p), cls);
      const lookup = aivssLookup(score, effectClass(p));
      assert.equal(lookup.aivss, aivss);
      assert.equal(lookup.band, band);
      assert.deepEqual(upliftRange(p), { min: u, max: u });
      assert.equal(toAivssVector(p), aivssVector);
    });
  }
});

describe('AIVSS: vector', () => {
  it('rejects vectors the reference calculator rejects', () => {
    const bad = [
      ['CVSS:4.0/AV:N', 'must start'],
      ['AIVSS:1.0/LC:D/CP:C/AP:N/RH:N', 'Missing ES'],
      ['AIVSS:1.0/CP:C/LC:D/AP:N/RH:N/ES:W', 'out of order'],
      ['AIVSS:1.0/LC:D/LC:D/CP:C/AP:N/RH:N/ES:W', 'twice'],
      ['AIVSS:1.0/LC:Q/CP:C/AP:N/RH:N/ES:W', 'not a valid value'],
      ['AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/ZZ:1', 'Unknown metric'],
      ['AIVSS:1.0/LC:D/CP:C/AP:N/SR:R/EX:W', 'pre-1.0 draft'],
      ['AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/U:9', 'result'],
      ['AIVSS:1.0/LC', 'Malformed'],
    ];
    for (const [vector, message] of bad) {
      const result = parseAivssVector(vector);
      assert.equal(result.ok, false, vector);
      assert.match(result.error, new RegExp(message), vector);
    }
    assert.equal(parseAivssVector(42).ok, false);
  });

  it('round-trips every metric value, ignoring surrounding spaces', () => {
    const p = profile('  AIVSS:1.0/LC:X/CP:S/AP:C/RH:P/ES:M  ');
    assert.deepEqual(p, { lc: 'X', cp: 'S', ap: 'C', rh: 'P', es: 'M' });
    assert.equal(toAivssVector(UNKNOWN_AGENTIC_PROFILE), 'AIVSS:1.0/LC:X/CP:X/AP:X/RH:X/ES:X');
    for (const metric of Object.values(AGENTIC_METRICS)) assert.ok(metric.values.X, `${metric.name} allows X`);
  });
});

describe('AIVSS: Effect Class', () => {
  it('follows the ordered ladder', () => {
    assert.equal(effectClass(profile('AIVSS:1.0/LC:N/CP:N/AP:L/RH:N/ES:N')), 'A2'); // lateral propagation
    assert.equal(effectClass(profile('AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:N')), 'A2'); // language + cross-session memory
    assert.equal(effectClass(profile('AIVSS:1.0/LC:D/CP:N/AP:N/RH:D/ES:N')), 'A2'); // language + demonstrated RH
    assert.equal(effectClass(profile('AIVSS:1.0/LC:D/CP:N/AP:N/RH:N/ES:W')), 'A1');
    assert.equal(effectClass(profile('AIVSS:1.0/LC:N/CP:S/AP:N/RH:N/ES:N')), 'A1');
    assert.equal(effectClass(profile('AIVSS:1.0/LC:M/CP:C/AP:N/RH:N/ES:N')), 'A1'); // mediated language does not reach A2
    assert.equal(effectClass(profile('AIVSS:1.0/LC:N/CP:N/AP:C/RH:N/ES:N')), 'A1');
    assert.equal(effectClass(profile('AIVSS:1.0/LC:N/CP:N/AP:N/RH:D/ES:N')), 'A1');
    assert.equal(effectClass(profile('AIVSS:1.0/LC:M/CP:N/AP:N/RH:P/ES:W')), 'A0'); // RH:P and ES never raise the class
  });

  it('applies a rule from known labels even when others are not sure', () => {
    assert.equal(effectClass(profile('AIVSS:1.0/LC:X/CP:X/AP:L/RH:X/ES:X')), 'A2');
    assert.equal(effectClass(profile('AIVSS:1.0/LC:D/CP:X/AP:X/RH:X/ES:X')), 'A1');
    assert.equal(effectClass(profile('AIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:N')), 'AX');
    assert.equal(effectClass(UNKNOWN_AGENTIC_PROFILE), 'AX');
  });

  it('gives the observed minimum and maximum class for not-sure labels', () => {
    assert.deepEqual(effectClassRange(UNKNOWN_AGENTIC_PROFILE), { min: 'A0', max: 'A2' });
    assert.deepEqual(effectClassRange(profile('AIVSS:1.0/LC:D/CP:X/AP:N/RH:N/ES:N')), { min: 'A1', max: 'A2' });
    assert.deepEqual(effectClassRange(profile('AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:X')), { min: 'A2', max: 'A2' });
  });

  it('explains the class in plain words', () => {
    assert.match(explainEffectClass(profile('AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W')), /^A2 \(Substantial\): .*documents.*memory persists across sessions/);
    assert.match(explainEffectClass(profile('AIVSS:1.0/LC:N/CP:N/AP:L/RH:N/ES:N')), /other tenants/);
    assert.match(explainEffectClass(profile('AIVSS:1.0/LC:D/CP:N/AP:N/RH:D/ES:N')), /reward hacking/);
    assert.match(explainEffectClass(profile('AIVSS:1.0/LC:D/CP:S/AP:C/RH:N/ES:N')), /^A1 .*directly.*within a session.*same agent/);
    assert.match(explainEffectClass(profile('AIVSS:1.0/LC:N/CP:C/AP:N/RH:D/ES:N')), /^A1 .*across sessions.*reward hacking/);
    assert.match(explainEffectClass(UNKNOWN_AGENTIC_PROFILE), /^AX .*not answered/);
    assert.match(explainEffectClass(profile('AIVSS:1.0/LC:M/CP:N/AP:N/RH:N/ES:N')), /^A0 /);
  });
});

describe('AIVSS: lookup tables', () => {
  it('reads every Table 12 cell and never goes below the CVSS score', () => {
    const cells = { Low: [2.0, 5.5, 7.1], Medium: [5.0, 7.5, 8.9], High: [8.0, 8.7, 9.5], Critical: [9.1, 9.7, 10.0] };
    for (const [band, [score, a1, a2]] of Object.entries(cells)) {
      assert.deepEqual(aivssLookup(score, 'A1'), { aivss: a1, band: scoreBand(a1), cvssBand: band, cell: a1, rule: 'cell' });
      assert.equal(aivssLookup(score, 'A2').aivss, a2);
      assert.deepEqual(aivssLookup(score, 'A0'), { aivss: score, band, cvssBand: band, cell: null, rule: 'cvss_score_unchanged' });
      assert.equal(aivssLookup(score, 'AX').rule, 'cvss_score_unchanged');
    }
    assert.deepEqual(aivssLookup(8.8, 'A1'), { aivss: 8.8, band: 'High', cvssBand: 'High', cell: 8.7, rule: 'cvss_score_floor' });
    assert.equal(aivssLookup(0, 'A2').aivss, 0);
    assert.throws(() => aivssLookup(10.1, 'A1'), RangeError);
    assert.throws(() => aivssLookup(Number.NaN, 'A1'), RangeError);
  });

  it('uses the calculator band boundaries', () => {
    const bands = [[0, 'None'], [0.1, 'Low'], [3.9, 'Low'], [4.0, 'Medium'], [6.9, 'Medium'], [7.0, 'High'], [8.9, 'High'], [9.0, 'Critical'], [10, 'Critical']];
    for (const [score, band] of bands) assert.equal(scoreBand(score), band, String(score));
    assert.equal(aivssLookup(3.9, 'A2').aivss, 7.1);
    assert.equal(aivssLookup(4.0, 'A2').aivss, 8.9);
    assert.equal(aivssLookup(6.9, 'A1').aivss, 7.5);
    assert.equal(aivssLookup(7.0, 'A1').aivss, 8.7);
  });

  it('gives Agentic Uplift U as a range while labels are not sure', () => {
    assert.deepEqual(upliftRange(profile('AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:X')), { min: 7, max: 9 });
    assert.deepEqual(upliftRange(profile('AIVSS:1.0/LC:I/CP:C/AP:N/RH:X/ES:W')), { min: 9, max: 10 });
    assert.deepEqual(upliftRange(UNKNOWN_AGENTIC_PROFILE), { min: 0, max: 10 });
  });
});

describe('AIVSS: findings', () => {
  const V4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N';
  const V31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N';
  const kev = { cveID: 'CVE-2024-0001' };

  it('prefers the CVSS v4.0 vector and resolves Exploit Maturity from CISA KEV', () => {
    const shown = { cvssScore: 6.1, cvssSource: 'CVSS_VECTOR', cvssVector: V31 };
    const inKev = resolveCvssBasis({ ...shown, cvssV4Vector: V4, kevEntry: kev });
    assert.equal(inKev.basis, 'v4.0');
    assert.equal(inKev.vector, `${V4}/E:A`);
    assert.equal(inKev.score, calculateCvssBaseScore(`${V4}/E:A`).score);
    assert.equal(inKev.exploitMaturity.e, 'A');

    const unresolved = resolveCvssBasis({ ...shown, cvssV4Vector: V4 });
    assert.equal(unresolved.exploitMaturity.e, 'X');
    assert.match(unresolved.exploitMaturity.reason, /unresolved/);
    assert.equal(unresolved.score, calculateCvssBaseScore(V4).score, 'E:X scores as the worst case');

    const stated = resolveCvssBasis({ ...shown, cvssV4Vector: `${V4}/E:P` });
    assert.equal(stated.exploitMaturity.e, 'P');
    assert.equal(stated.score, 9.2);
    assert.equal(resolveCvssBasis({ ...shown, cvssV4Vector: `${V4}/E:P`, kevEntry: kev }).vector, `${V4}/E:A`, 'KEV overrides');

    // A v4.0 vector supplying the shown score is used even without cvssV4Vector.
    assert.equal(resolveCvssBasis({ cvssScore: 9.3, cvssSource: 'CVSS_VECTOR', cvssVector: V4 }).basis, 'v4.0');
  });

  it('falls back to the score it has, and says so', () => {
    assert.deepEqual(resolveCvssBasis({ cvssScore: 6.1, cvssSource: 'CVSS_VECTOR', cvssVector: V31 }), {
      score: 6.1,
      basis: 'v3.1',
      vector: V31,
    });
    assert.equal(resolveCvssBasis({ cvssScore: 7.5, cvssSource: 'OSV_SCORE' }).basis, 'advisory');
    assert.equal(resolveCvssBasis({ cvssScore: 7.8, cvssSource: 'ESTIMATED' }).basis, 'estimated');
    assert.equal(resolveCvssBasis({ cvssScore: 7.8 }).basis, 'estimated');
    // An invalid v4.0 vector (e.g. from an imported workspace) is ignored, not guessed.
    assert.equal(resolveCvssBasis({ cvssScore: 7.8, cvssSource: 'ESTIMATED', cvssV4Vector: 'CVSS:4.0/AV:N' }).basis, 'estimated');
  });

  it('assesses a finding: firm result for a confirmed profile', () => {
    const a = assessFinding({ cvssScore: 6.1, cvssSource: 'CVSS_VECTOR', cvssVector: V31 }, profile('AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W'));
    assert.equal(a.cvssBasis, 'v3.1');
    assert.equal(a.approximate, true);
    assert.equal(a.effectClass, 'A2');
    assert.equal(a.provisional, false);
    assert.deepEqual([a.aivss, a.aivssMin, a.aivssMax, a.band], [8.9, 8.9, 8.9, 'High']);
    assert.equal(a.uplift, 9);
    assert.equal(a.asi, 'ASI04');
    assert.equal(a.cvssVector, undefined, 'only a v4.0 basis carries a resolved vector');
    assert.deepEqual(a.unknownMetrics, []);
  });

  it('assesses a finding: provisional range while the profile is not answered', () => {
    const a = assessFinding({ cvssScore: 6.1, cvssSource: 'CVSS_VECTOR', cvssVector: V31 }, UNKNOWN_AGENTIC_PROFILE);
    assert.equal(a.effectClass, 'AX');
    assert.equal(a.provisional, true);
    assert.deepEqual([a.aivss, a.aivssMin, a.aivssMax, a.bandMax], [6.1, 6.1, 8.9, 'High']);
    assert.equal(a.uplift, null);
    assert.deepEqual(a.unknownMetrics, ['LC', 'CP', 'AP', 'RH', 'ES']);
  });

  it('assesses a finding on a CVSS v4.0 basis as exact', () => {
    const a = assessFinding({ cvssScore: 9.2, cvssV4Vector: `${V4}/E:P` }, profile('AIVSS:1.0/LC:D/CP:S/AP:C/RH:N/ES:M'));
    assert.equal(a.approximate, false);
    assert.equal(a.cvssVector, `${V4}/E:P`);
    assert.equal(a.aivss, 9.7); // matches the ASI01 example
  });

  it('keeps the CVSS v4.0 vector of an advisory whose shown score is CVSS v3.1', () => {
    const pkg = { id: 'p1', ecosystem: 'PyPI', name: 'langchain', version: '0.0.1', scope: 'runtime', sourceFile: 'requirements.txt', sourceType: 'requirements.txt' };
    const advisory = {
      id: 'GHSA-test-0001',
      modified: '2026-01-01T00:00:00Z',
      aliases: ['CVE-2099-0001'],
      summary: 'Prompt injection',
      severity: [
        { type: 'CVSS_V3', score: V31 },
        { type: 'CVSS_V4', score: V4 },
      ],
      affected: [{ package: { ecosystem: 'PyPI', name: 'langchain' } }],
    };
    const findings = correlateWorkspaceFindings({
      packages: [pkg],
      advisoriesByPackageKey: new Map([[packageKey('PyPI', 'langchain', '0.0.1'), [advisory]]]),
      vitRecords: [],
      artifactRecords: [],
    });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].cvssVector, V31, 'the shown score still comes from the first vector');
    assert.equal(findings[0].cvssV4Vector, V4);
    assert.equal(resolveCvssBasis(findings[0]).basis, 'v4.0');
  });
});
