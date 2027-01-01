import assert from 'node:assert/strict';
import test from 'node:test';

import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { buildCycloneDxSbomVexPayload } from '@/src/lib/exporters';
import { assessRepoFinding, resolveAgenticProfile } from '@/src/lib/aivss';
import { DEFAULT_POLICY, evaluatePolicy, parsePolicyConfig } from '@/src/lib/policy-engine';
import { detectPqcPackage, isPqcAdvisoryId } from '@/src/lib/pqc-audit';
import { SECURE_CODING_RULES } from '@/src/rules';

test('detectPqcPackage classifies Tier 1 IMMEDIATE, Tier 2 CURVE_2027, PyPI normalization, and dev-only skip', () => {
  // Tier 1: pairing / DSA / deprecated DH
  const bls = detectPqcPackage({ ecosystem: 'npm', name: '@noble/bls12-381', scope: 'runtime' });
  assert.ok(bls);
  assert.equal(bls.tier, 'IMMEDIATE');
  assert.equal(bls.advisoryId, 'PQC-IMMEDIATE-MITIGATION');
  assert.equal(bls.severity, 'HIGH');
  assert.equal(bls.cutoffDate, 'Immediate');
  assert.equal(bls.matchedRuleId, 'pqc-immediate-deprecated-crypto');

  // PyPI PEP 503 normalization (underscore vs hyphen)
  const pyEccUnderscore = detectPqcPackage({ ecosystem: 'PyPI', name: 'py_ecc', scope: 'runtime' });
  const pyEccHyphen = detectPqcPackage({ ecosystem: 'PyPI', name: 'py-ecc', scope: 'runtime' });
  assert.ok(pyEccUnderscore && pyEccHyphen);
  assert.equal(pyEccUnderscore.tier, 'IMMEDIATE');
  assert.equal(pyEccHyphen.tier, 'IMMEDIATE');

  // Tier 2: sub-384-bit curves (P-256 / Ed25519 / secp256k1)
  const ed = detectPqcPackage({ ecosystem: 'npm', name: '@noble/ed25519', scope: 'runtime' });
  assert.ok(ed);
  assert.equal(ed.tier, 'CURVE_2027');
  assert.equal(ed.advisoryId, 'PQC-CURVE-2027');
  assert.equal(ed.severity, 'MEDIUM');
  assert.equal(ed.cutoffDate, '2027-12-31');
  assert.equal(ed.matchedRuleId, 'pqc-curve-2027-migration');

  // Dev-only dependencies are skipped to avoid noise
  assert.equal(
    detectPqcPackage({ ecosystem: 'npm', name: 'dsa.js', scope: 'dev' }),
    null
  );

  // Clean runtime packages are unaffected
  assert.equal(detectPqcPackage({ ecosystem: 'npm', name: 'react', scope: 'runtime' }), null);
});

test('correlateWorkspaceFindings emits PQC findings linked to OWASP A04:2025 and secure coding rules', () => {
  const packages = [
    {
      ecosystem: 'npm',
      name: 'dsa.js',
      version: '1.0.0',
      sourceFile: 'package.json',
      scope: 'runtime',
    },
    {
      ecosystem: 'crates.io',
      name: 'ed25519-dalek',
      version: '2.1.1',
      sourceFile: 'Cargo.lock',
      scope: 'runtime',
    },
    {
      ecosystem: 'npm',
      name: '@noble/secp256k1',
      version: '2.1.0',
      sourceFile: 'package.json',
      scope: 'dev',
    },
  ];

  const findings = correlateWorkspaceFindings({
    packages,
    advisoriesByPackageKey: new Map(),
    vitRecords: [],
    artifactRecords: [],
  });

  const immediate = findings.find(
    (f) => f.cveId === 'PQC-IMMEDIATE-MITIGATION' && f.packageName === 'dsa.js'
  );
  const curve2027 = findings.find(
    (f) => f.cveId === 'PQC-CURVE-2027' && f.packageName === 'ed25519-dalek'
  );
  const devSkipped = findings.find((f) => f.packageName === '@noble/secp256k1');

  assert.ok(immediate, 'expected Tier 1 PQC finding for dsa.js');
  assert.equal(immediate.severity, 'HIGH');
  assert.equal(immediate.owaspCategory, 'A04:2025');
  assert.deepEqual(immediate.cweIds, ['CWE-327']);
  assert.equal(immediate.matchedRuleId, 'pqc-immediate-deprecated-crypto');

  assert.ok(curve2027, 'expected Tier 2 PQC finding for ed25519-dalek');
  assert.equal(curve2027.severity, 'MEDIUM');
  assert.equal(curve2027.owaspCategory, 'A04:2025');
  assert.deepEqual(curve2027.cweIds, ['CWE-327']);
  assert.equal(curve2027.matchedRuleId, 'pqc-curve-2027-migration');

  assert.equal(devSkipped, undefined, 'dev-only @noble/secp256k1 dependency should not emit PQC finding');

  // Verify both matchedRuleIds exist in SECURE_CODING_RULES so View Fix comparator works
  const ruleIds = new Set(SECURE_CODING_RULES.map((r) => r.id));
  assert.ok(ruleIds.has('pqc-immediate-deprecated-crypto'));
  assert.ok(ruleIds.has('pqc-curve-2027-migration'));
});

test('evaluatePolicy respects blockOnImmediatePqcCrypto toggle and valid waivers', () => {
  const findings = correlateWorkspaceFindings({
    packages: [
      {
        ecosystem: 'npm',
        name: '@noble/bls12-381',
        version: '3.1.0',
        sourceFile: 'package.json',
        scope: 'runtime',
      },
    ],
    advisoriesByPackageKey: new Map(),
    vitRecords: [],
    artifactRecords: [],
  });
  const pqcFinding = findings.find((f) => f.cveId === 'PQC-IMMEDIATE-MITIGATION');
  assert.ok(pqcFinding);

  // Default policy (opt-in disabled): does not fail on PQC
  assert.equal(DEFAULT_POLICY.blockOnImmediatePqcCrypto, false);
  const passEval = evaluatePolicy(findings, {}, { ...DEFAULT_POLICY, maxCvssThreshold: 9.0 });
  assert.equal(passEval.status, 'PASS');
  assert.equal(passEval.violations.filter((v) => v.rule === 'PQC_CRYPTO').length, 0);

  // Opt-in enabled via parsePolicyConfig
  const strictPolicy = parsePolicyConfig({
    maxCvssThreshold: 9.0,
    blockOnImmediatePqcCrypto: true,
  });
  assert.equal(strictPolicy.blockOnImmediatePqcCrypto, true);
  const failEval = evaluatePolicy(findings, {}, strictPolicy);
  assert.equal(failEval.status, 'FAIL');
  assert.equal(failEval.violations.filter((v) => v.rule === 'PQC_CRYPTO').length, 1);

  // Valid waiver suppresses PQC_CRYPTO violation
  const futureDate = new Date(Date.now() + 30 * 86400_000).toISOString();
  const waivedEval = evaluatePolicy(
    findings,
    {
      [pqcFinding.id]: {
        findingId: pqcFinding.id,
        status: 'ACCEPTED_RISK',
        note: 'Tracked in Q1 PQC migration epic',
        waiverExpiresAt: futureDate,
        updatedAt: new Date().toISOString(),
      },
    },
    strictPolicy
  );
  assert.equal(waivedEval.status, 'PASS');
});

test('buildCycloneDxSbomVexPayload annotates PQC components with CBOM properties', () => {
  const packages = [
    {
      ecosystem: 'npm',
      name: '@noble/bls12-381',
      version: '3.1.0',
      sourceFile: 'package.json',
      scope: 'runtime',
    },
    {
      ecosystem: 'npm',
      name: '@noble/ed25519',
      version: '2.2.3',
      sourceFile: 'package.json',
      scope: 'runtime',
    },
    {
      ecosystem: 'npm',
      name: 'react',
      version: '19.0.0',
      sourceFile: 'package.json',
      scope: 'runtime',
    },
  ];

  const cdx = buildCycloneDxSbomVexPayload(packages, [], {});
  const blsComp = cdx.components.find((c) => c.name === '@noble/bls12-381');
  const edComp = cdx.components.find((c) => c.name === '@noble/ed25519');
  const reactComp = cdx.components.find((c) => c.name === 'react');

  assert.ok(blsComp && edComp && reactComp);

  const blsProps = new Map((blsComp.properties || []).map((p) => [p.name, p.value]));
  assert.equal(blsProps.get('vulnlens:pqcTier'), 'IMMEDIATE');
  assert.equal(blsProps.get('vulnlens:pqcCutoffDate'), 'Immediate');
  assert.ok(blsProps.get('vulnlens:pqcReplacement')?.includes('ML-DSA'));

  const edProps = new Map((edComp.properties || []).map((p) => [p.name, p.value]));
  assert.equal(edProps.get('vulnlens:pqcTier'), 'CURVE_2027');
  assert.equal(edProps.get('vulnlens:pqcCutoffDate'), '2027-12-31');

  const reactProps = new Map((reactComp.properties || []).map((p) => [p.name, p.value]));
  assert.equal(reactProps.has('vulnlens:pqcTier'), false);
});

test('PQC advisories never trip the CVSS, AIVSS or SLA gates while blockOnImmediatePqcCrypto is off', () => {
  const findings = correlateWorkspaceFindings({
    packages: [
      { ecosystem: 'npm', name: '@noble/bls12-381', version: '3.1.0', sourceFile: 'package.json', scope: 'runtime' },
      { ecosystem: 'npm', name: '@noble/ed25519', version: '2.2.3', sourceFile: 'package.json', scope: 'runtime' },
    ],
    advisoriesByPackageKey: new Map(),
    vitRecords: [],
    artifactRecords: [],
  }).map((f) => ({ ...f, slaDaysRemaining: -30 }));
  assert.equal(findings.filter((f) => isPqcAdvisoryId(f.cveId)).length, 2);

  const profile = { vector: 'AIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W' };
  const loose = evaluatePolicy(
    findings,
    {},
    { ...DEFAULT_POLICY, maxCvssThreshold: 0.1, maxAivssThreshold: 0.1 },
    undefined,
    profile
  );
  assert.equal(loose.status, 'PASS');
  assert.deepEqual(loose.violations, []);

  // AIVSS does not score migration notices, so they are not ranked above real vulnerabilities.
  for (const f of findings) {
    assert.equal(assessRepoFinding(f, resolveAgenticProfile(profile)), null);
  }

  // The opt-in rule still blocks the immediate tier only.
  const strict = evaluatePolicy(findings, {}, { ...DEFAULT_POLICY, blockOnImmediatePqcCrypto: true });
  assert.equal(strict.status, 'FAIL');
  assert.deepEqual(
    strict.violations.map((v) => `${v.rule} ${v.packageName}`),
    ['PQC_CRYPTO @noble/bls12-381']
  );
});

test('PQC detection skips Browserify crypto shims and general-purpose EC libraries', () => {
  for (const [ecosystem, name] of [
    ['npm', 'diffie-hellman'],
    ['npm', 'create-ecdh'],
    ['npm', 'elliptic'],
    ['PyPI', 'ecdsa'],
  ]) {
    assert.equal(detectPqcPackage({ ecosystem, name, scope: 'runtime' }), null, `${ecosystem}:${name}`);
  }
  const ruleIds = new Set(
    SECURE_CODING_RULES.filter((r) => r.id.startsWith('pqc-')).flatMap((r) => r.relatedPackages ?? [])
  );
  for (const name of ['diffie-hellman', 'create-ecdh', 'elliptic', 'ecdsa']) {
    assert.equal(ruleIds.has(name), false, `${name} should not be linked to a PQC fix card`);
  }
});
