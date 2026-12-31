import assert from 'node:assert/strict';
import test from 'node:test';
import { buildFindingsCsvString, buildSarifReportPayload } from '@/src/lib/exporters';
import { DEFAULT_POLICY, evaluatePolicy, parsePolicyConfig } from '@/src/lib/policy-engine';

const SAMPLE_FINDING = {
  id: 'f-aivss-1',
  cveId: 'CVE-2025-99999',
  advisoryId: 'GHSA-xxxx-yyyy-zzzz',
  packageName: 'langchain-core',
  ecosystem: 'PyPI',
  scope: 'runtime',
  severity: 'MEDIUM',
  cvssScore: 6.5,
  cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N',
  cvssSource: 'CVSS_VECTOR',
  lifecycleState: 'PREDICTED_EARLY',
  manifestVersion: '0.2.0',
  fixedVersion: '0.3.1',
  manifestSource: 'requirements.txt',
  title: 'Prompt injection via serialization gadget',
  summary: 'Untrusted input can alter tool invocation parameters.',
  owaspCategory: 'A03:2025',
  owaspName: 'Software Supply Chain Failures',
  owaspAsvs: 'ASVS V14.2',
  cweIds: ['CWE-502'],
  aliases: [],
};

const A2_PROFILE = {
  vector: 'AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W',
  updatedAt: '2026-12-26T00:00:00.000Z',
};

test('parsePolicyConfig validates optional maxAivssThreshold', () => {
  assert.equal(parsePolicyConfig({}).maxAivssThreshold, undefined);
  assert.equal(parsePolicyConfig({ maxAivssThreshold: 0 }).maxAivssThreshold, undefined);
  assert.equal(parsePolicyConfig({ maxAivssThreshold: 7.5 }).maxAivssThreshold, 7.5);
  assert.equal(parsePolicyConfig({ maxAivssThreshold: 14 }).maxAivssThreshold, 10);
});

test('evaluatePolicy flags AIVSS_THRESHOLD when agentic profile uplifts finding above threshold', () => {
  const policy = {
    ...DEFAULT_POLICY,
    maxCvssThreshold: 9.0, // CVSS 6.5 passes CVSS gate
    maxAivssThreshold: 7.0, // A2 uplift pushes AIVSS above 7.0
    failOnCisaKev: false,
    blockOnSlaOverdue: false,
  };

  // Without agentic profile, AIVSS gate is inactive -> PASS
  const noProfile = evaluatePolicy([SAMPLE_FINDING], {}, policy, new Date('2026-12-26'), null);
  assert.equal(noProfile.status, 'PASS');
  assert.equal(noProfile.violations.length, 0);

  // With A2 agentic profile, AIVSS >= 7.0 -> FAIL with AIVSS_THRESHOLD
  const withProfile = evaluatePolicy(
    [SAMPLE_FINDING],
    {},
    policy,
    new Date('2026-12-26'),
    A2_PROFILE
  );
  assert.equal(withProfile.status, 'FAIL');
  assert.equal(withProfile.violations.length, 1);
  assert.equal(withProfile.violations[0].rule, 'AIVSS_THRESHOLD');
  assert.match(withProfile.violations[0].reason, /AIVSS/);
  assert.match(withProfile.violations[0].reason, /A2/);

  // Valid waiver still suppresses AIVSS_THRESHOLD violation
  const waived = evaluatePolicy(
    [SAMPLE_FINDING],
    {
      'f-aivss-1': {
        findingId: 'f-aivss-1',
        status: 'ACCEPTED_RISK',
        note: 'Mitigated via sandboxed tool runner',
        waiverExpiresAt: '2027-06-01',
        updatedAt: '2026-12-26T00:00:00.000Z',
      },
    },
    policy,
    new Date('2026-12-26'),
    A2_PROFILE
  );
  assert.equal(waived.status, 'PASS');
  assert.equal(waived.waivedFindings, 1);
});

test('buildSarifReportPayload embeds OWASP AIVSS v1.0 properties when profile is active', () => {
  const withoutProfile = buildSarifReportPayload([SAMPLE_FINDING], {});
  assert.equal(withoutProfile.runs[0].tool.driver.version, '2.3.0');
  assert.equal(withoutProfile.runs[0].results[0].properties.aivssScore, undefined);

  const withProfile = buildSarifReportPayload([SAMPLE_FINDING], {}, A2_PROFILE);
  const result = withProfile.runs[0].results[0];
  const rule = withProfile.runs[0].tool.driver.rules[0];
  assert.equal(withProfile.runs[0].tool.driver.version, '2.3.0');
  assert.ok(result.properties.aivssScore >= SAMPLE_FINDING.cvssScore);
  assert.equal(result.properties.aivssEffectClass, 'A2');
  assert.equal(result.properties.aivssVector, A2_PROFILE.vector);
  assert.equal(result.properties.aivssAsi, 'ASI04');
  assert.ok(Array.isArray(result.properties.aivssRange));
  assert.ok(rule.properties.tags.includes('OWASP-AIVSS'));
  assert.match(result.message.text, /AIVSS \d+\.\d \[A2\]/);
});

test('buildFindingsCsvString inserts AIVSS columns after CVSS only when profile is active', () => {
  const csvWithout = buildFindingsCsvString([SAMPLE_FINDING], {});
  const headerWithout = csvWithout.split('\n')[0];
  assert.ok(headerWithout.startsWith('Severity,CVSS,CVE,'));
  assert.equal(headerWithout.includes('AIVSS'), false);

  const csvWith = buildFindingsCsvString([SAMPLE_FINDING], {}, A2_PROFILE);
  const [headerWith, rowWith] = csvWith.split('\n');
  assert.ok(headerWith.startsWith('Severity,CVSS,AIVSS,AIVSS Effect Class,AIVSS Vector,CVE,'));
  assert.match(rowWith, /,A2,AIVSS:1\.0\/LC:I\/CP:C\/AP:C\/RH:N\/ES:W,/);
});
