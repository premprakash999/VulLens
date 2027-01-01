import assert from 'node:assert/strict';
import test from 'node:test';

import { DEFAULT_POLICY, evaluatePolicy } from '@/src/lib/policy-engine';
import { buildOpenVexDocument, parseVexDocumentToTriageNotes } from '@/src/lib/vex-governance';

const finding = (id, packageName, overrides = {}) => ({
  id,
  cveId: 'CVE-2024-0001',
  aliases: [],
  ecosystem: 'npm',
  packageName,
  manifestVersion: '1.0.0',
  scope: 'runtime',
  severity: 'CRITICAL',
  cvssScore: 9.8,
  ...overrides,
});

const lodash = finding('f-lodash', 'lodash');
const scoped = finding('f-scoped', '@scope/lib');
const maven = finding('f-maven', 'org.apache:log4j', { ecosystem: 'Maven' });
const pypiLodash = finding('f-pypi', 'lodash', { ecosystem: 'PyPI' });
const ALL = [lodash, scoped, maven, pypiLodash];

const openVex = (...statements) => JSON.stringify({ '@context': 'https://openvex.dev/ns/v0.2.0', statements });
const stmt = (status, ids, extra = {}) => ({
  vulnerability: { name: 'CVE-2024-0001' },
  products: ids.map((id) => ({ '@id': id })),
  status,
  ...extra,
});
const cdx = (...vulnerabilities) => JSON.stringify({ bomFormat: 'CycloneDX', vulnerabilities });

test('OpenVEX "affected" is not a waiver: the gate still fails', () => {
  const notes = parseVexDocumentToTriageNotes(openVex(stmt('affected', ['pkg:npm/lodash'])), ALL);
  assert.deepEqual(notes, {});
  assert.equal(evaluatePolicy([lodash], notes, DEFAULT_POLICY).status, 'FAIL');
});

test('VulnLens risk-acceptance metadata is kept, but cannot contradict the OpenVEX status', () => {
  const accepted = parseVexDocumentToTriageNotes(
    openVex(stmt('affected', ['pkg:npm/lodash'], { vulnlens: { triageStatus: 'ACCEPTED_RISK', waiverExpiresAt: '2027-06-30' } })),
    ALL
  );
  assert.equal(accepted['f-lodash']?.status, 'ACCEPTED_RISK');
  assert.equal(accepted['f-lodash']?.waiverExpiresAt, '2027-06-30');

  const contradicting = parseVexDocumentToTriageNotes(
    openVex(stmt('affected', ['pkg:npm/lodash'], { vulnlens: { triageStatus: 'FALSE_POSITIVE' } })),
    ALL
  );
  assert.deepEqual(contradicting, {});
});

test('OpenVEX statements without a package reference are skipped, not applied to every package', () => {
  assert.deepEqual(parseVexDocumentToTriageNotes(openVex(stmt('not_affected', [])), ALL), {});
  const badId = { ...stmt('not_affected', []), products: [{ '@id': 5 }, { id: 'pkg:npm/lodash' }] };
  assert.deepEqual(parseVexDocumentToTriageNotes(openVex(badId), ALL), {});
});

test('OpenVEX matching respects purl type and pinned version', () => {
  const npmOnly = parseVexDocumentToTriageNotes(openVex(stmt('not_affected', ['pkg:npm/lodash'])), ALL);
  assert.deepEqual(Object.keys(npmOnly), ['f-lodash']);

  const otherVersion = parseVexDocumentToTriageNotes(openVex(stmt('fixed', ['pkg:npm/lodash@9.9.9'])), ALL);
  assert.deepEqual(otherVersion, {});

  const sameVersion = parseVexDocumentToTriageNotes(openVex(stmt('fixed', ['pkg:npm/lodash@1.0.0'])), ALL);
  assert.equal(sameVersion['f-lodash']?.status, 'MITIGATED');
});

test('OpenVEX subcomponents name the affected package under an application product', () => {
  const doc = openVex({
    vulnerability: { name: 'CVE-2024-0001' },
    products: [{ '@id': 'pkg:github/acme/app@main', subcomponents: [{ '@id': 'pkg:npm/lodash@1.0.0' }] }],
    status: 'not_affected',
    justification: 'vulnerable_code_not_present',
  });
  assert.deepEqual(Object.keys(parseVexDocumentToTriageNotes(doc, ALL)), ['f-lodash']);
});

test('OpenVEX export round-trips scoped npm and Maven packages', () => {
  const notes = Object.fromEntries(
    [scoped, maven].map((f) => [f.id, { findingId: f.id, status: 'FALSE_POSITIVE', note: 'x', updatedAt: '2026-12-31' }])
  );
  const doc = buildOpenVexDocument([scoped, maven], notes);
  assert.deepEqual(
    doc.statements.map((s) => s.products[0]['@id']),
    ['pkg:npm/%40scope/lib@1.0.0', 'pkg:maven/org.apache/log4j@1.0.0']
  );
  const back = parseVexDocumentToTriageNotes(JSON.stringify(doc), ALL);
  assert.deepEqual(Object.keys(back).sort(), ['f-maven', 'f-scoped']);

  // Unencoded scoped purls written by other tools still match.
  const legacy = parseVexDocumentToTriageNotes(openVex(stmt('not_affected', ['pkg:npm/@scope/lib@1.0.0'])), ALL);
  assert.deepEqual(Object.keys(legacy), ['f-scoped']);
});

test('CycloneDX "exploitable" stays open unless the response is will_not_fix', () => {
  const affects = [{ ref: 'pkg:npm/lodash@1.0.0' }];
  const exploitable = parseVexDocumentToTriageNotes(cdx({ id: 'CVE-2024-0001', analysis: { state: 'exploitable' }, affects }), ALL);
  assert.deepEqual(exploitable, {});
  assert.equal(evaluatePolicy([lodash], exploitable, DEFAULT_POLICY).status, 'FAIL');

  const unknown = parseVexDocumentToTriageNotes(cdx({ id: 'CVE-2024-0001', analysis: {}, affects }), ALL);
  assert.deepEqual(unknown, {});

  const accepted = parseVexDocumentToTriageNotes(
    cdx({
      id: 'CVE-2024-0001',
      analysis: { state: 'exploitable', response: ['will_not_fix'], detail: 'Accepted · Waiver expires: 2027-03-01' },
      affects,
    }),
    ALL
  );
  assert.equal(accepted['f-lodash']?.status, 'ACCEPTED_RISK');
  assert.equal(accepted['f-lodash']?.waiverExpiresAt, '2027-03-01');
});

test('CycloneDX entries only apply to the components listed in affects', () => {
  const none = parseVexDocumentToTriageNotes(cdx({ id: 'CVE-2024-0001', analysis: { state: 'not_affected' } }), ALL);
  assert.deepEqual(none, {});
  const one = parseVexDocumentToTriageNotes(
    cdx({ id: 'CVE-2024-0001', analysis: { state: 'not_affected' }, affects: [{ ref: 'pkg:maven/org.apache/log4j@1.0.0' }] }),
    ALL
  );
  assert.deepEqual(Object.keys(one), ['f-maven']);
});

test('CycloneDX matching also checks advisory aliases', () => {
  const aliased = finding('f-alias', 'lodash', { cveId: 'GHSA-xxxx-yyyy-zzzz', aliases: ['CVE-2024-0001'] });
  const notes = parseVexDocumentToTriageNotes(
    cdx({ id: 'CVE-2024-0001', analysis: { state: 'resolved' }, affects: [{ ref: 'pkg:npm/lodash' }] }),
    [aliased]
  );
  assert.equal(notes['f-alias']?.status, 'MITIGATED');
});
