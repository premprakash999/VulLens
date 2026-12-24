import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { calculateCvssBaseScore } from '@/src/lib/cvss';
import {
  detectSourceFileType,
  parseCargoToml,
  parseGemfileLock,
  parseGitHubActionsWorkflow,
  parseYarnLock,
} from '@/src/lib/parsers';
import { evaluatePolicy, parsePolicyConfig, DEFAULT_POLICY } from '@/src/lib/policy-engine';
import { buildUpgradePlan, buildTicketCsv } from '@/src/lib/upgrade-planner';
import { findMatchingRule, SECURE_CODING_RULES } from '@/src/rules';
import { hydrateFindingsWithLiveEpss } from '@/src/lib/epss-client';
import {
  clearScopedWebStorage,
  migrateAndValidateWorkspaceSnapshot,
  WORKSPACE_SCHEMA_VERSION,
  WorkspaceConflictError,
} from '@/src/lib/indexeddb';
import { sanitizeImportedWorkspace } from '@/src/lib/sanitize';

describe('CVSS calculator', () => {
  it('scores canonical vectors', () => {
    assert.equal(calculateCvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')?.score, 9.8);
    assert.equal(calculateCvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')?.score, 10);
    assert.equal(calculateCvssBaseScore('garbage'), null);
  });

  // Expected scores match the FIRST CVSS v4.0 reference calculator.
  it('scores CVSS v4.0 vectors exactly like the FIRST reference calculator', () => {
    const cases = [
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H', 10.0],
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 9.3],
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.7],
      ['CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', 8.5],
      ['CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H', 6.4],
      ['CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N', 2.3],
      ['CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N', 1.0],
      ['CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N', 0.0],
      // Threat metric (exploit maturity).
      ['CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A', 7.3],
      ['CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:P', 5.9],
      ['CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:A/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:U', 4.1],
      // Environmental metrics, including MSI:S (safety) and security requirements.
      [
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/MAV:N/MAC:L/MAT:N/MPR:N/MUI:N/MVC:H/MVI:H/MVA:H/MSC:H/MSI:S/MSA:S',
        10.0,
      ],
      [
        'CVSS:4.0/AV:A/AC:H/AT:N/PR:N/UI:A/VC:N/VI:N/VA:H/SC:N/SI:L/SA:N/S:N/AU:N/R:I/V:D/RE:L/U:Amber/MAV:A/MAC:L/MAT:P/MPR:N/MUI:P/MVC:H/MVI:L/MVA:H/MSC:H/MSI:H/MSA:L/CR:L/IR:L/AR:H/E:P',
        5.6,
      ],
      [
        'CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:L/SA:L/S:P/AU:Y/R:I/V:D/RE:H/U:Amber/MAV:L/MAC:H/MAT:P/MPR:N/MUI:A/MVC:H/MVI:H/MVA:N/MSC:N/MSI:S/MSA:N/CR:L/IR:L/AR:M/E:U',
        5.8,
      ],
    ];
    for (const [vector, expected] of cases) {
      const result = calculateCvssBaseScore(vector);
      assert.equal(result?.version, '4.0', vector);
      assert.equal(result?.score, expected, vector);
    }
    assert.equal(calculateCvssBaseScore('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')?.severity, 'CRITICAL');
    assert.equal(calculateCvssBaseScore('CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:H/SI:N/SA:H')?.severity, 'MEDIUM');
  });

  it('rejects malformed CVSS v4.0 vectors instead of guessing a score', () => {
    const full = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';
    assert.equal(calculateCvssBaseScore('CVSS:4.0/AV:N/AC:L/PR:N/UI:N/VC:H/VI:H/VA:H'), null, 'missing base metrics');
    assert.equal(calculateCvssBaseScore(`${full}/AV:L`), null, 'repeated metric');
    assert.equal(calculateCvssBaseScore(`${full}/E:Q`), null, 'invalid value');
    assert.equal(calculateCvssBaseScore(`${full}/ZZ:N`), null, 'unknown metric');
    assert.equal(calculateCvssBaseScore(`${full}/E`), null, 'metric without value');
    assert.equal(calculateCvssBaseScore(`  ${full}  `)?.score, 9.3, 'surrounding spaces are ignored');
  });
});

describe('new parsers', () => {
  it('detects file types', () => {
    assert.equal(detectSourceFileType('yarn.lock', ''), 'yarn.lock');
    assert.equal(detectSourceFileType('Cargo.toml', ''), 'Cargo.toml');
    assert.equal(detectSourceFileType('Gemfile.lock', ''), 'Gemfile.lock');
    assert.equal(detectSourceFileType('ci.yml', 'on: push\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4'), 'github-actions');
  });
  it('parses Cargo.toml', () => {
    const pk = parseCargoToml('[dependencies]\nserde = "1.0.1"\ntokio = { version = "1.2.0" }\n');
    assert.ok(pk.some((p) => p.name === 'serde' && p.version.startsWith('1.0')));
  });
  it('flags unpinned GitHub Actions', () => {
    const wf = 'on: pull_request_target\npermissions: write-all\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: tj-actions/changed-files@v35\n';
    const r = parseGitHubActionsWorkflow(wf, '.github/workflows/ci.yml');
    assert.ok(r.artifacts.length > 0);
  });
  it('parses yarn.lock v1', () => {
    const pk = parseYarnLock('lodash@^4.17.0:\n  version "4.17.20"\n  resolved "x"\n');
    assert.ok(pk.some((p) => p.name === 'lodash' && p.version === '4.17.20'));
  });
  it('parses Gemfile.lock', () => {
    const pk = parseGemfileLock('GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n');
    assert.ok(pk.some((p) => p.name === 'rack' && p.version === '2.2.3'));
  });
});

describe('rules', () => {
  it('has 29+ rules and word-boundary matching', () => {
    assert.ok(SECURE_CODING_RULES.length >= 29);
    assert.equal(findMatchingRule({ packageName: 'nodemailer' })?.relatedPackages.includes('node'), undefined);
  });
});

describe('policy + planner', () => {
  const mk = (o) => ({ id: 'f1', cveId: 'CVE-1', packageName: 'a', ecosystem: 'npm', scope: 'runtime', cvssScore: 9, severity: 'CRITICAL', fixedVersion: '2.0.0', manifestVersion: '1.0.0', aliases: [], ...o });
  it('fails on KEV and passes with valid waiver', () => {
    const f = [mk({ kevEntry: { cveId: 'CVE-1' } })];
    assert.equal(evaluatePolicy(f, {}, DEFAULT_POLICY, '2026-01-01').status, 'FAIL');
    const notes = { f1: { findingId: 'f1', status: 'ACCEPTED_RISK', note: '', waiverExpiresAt: '2026-12-31', updatedAt: '' } };
    assert.equal(evaluatePolicy(f, notes, DEFAULT_POLICY, '2026-01-01').status, 'PASS');
    const expired = evaluatePolicy(f, { f1: { ...notes.f1, waiverExpiresAt: '2025-01-01' } }, DEFAULT_POLICY, '2026-01-01');
    assert.equal(expired.expiredWaivers, 1);
    assert.equal(expired.status, 'FAIL');
  });
  it('clamps untrusted policy JSON', () => {
    assert.equal(parsePolicyConfig({ maxCvssThreshold: 99 }).maxCvssThreshold, 10);
  });
  it('groups upgrades per package using highest fix', () => {
    const plan = buildUpgradePlan([mk({}), mk({ id: 'f2', cveId: 'CVE-2', fixedVersion: '2.1.0' })]);
    assert.equal(plan.length, 1);
    assert.equal(plan[0].targetVersion, '2.1.0');
    assert.equal(plan[0].resolvesCves.length, 2);
    assert.ok(buildTicketCsv(plan).includes('Upgrade a'));
  });
});

describe('EPSS hydration', () => {
  it('skips network in air-gap and labels estimated', async () => {
    const r = await hydrateFindingsWithLiveEpss([{ cveId: 'CVE-2021-44228', aliases: [] }], 'AIR_GAPPED');
    assert.equal(r.usedLiveApi, false);
    assert.equal(r.findings[0].epssSource, 'ESTIMATED');
  });
});

describe('workspace policyConfig import', () => {
  it('clamps out-of-range values and strips prototype pollution', () => {
    const raw = JSON.stringify({
      documents: [],
      policyConfig: {
        name: 'Strict Prod',
        maxCvssThreshold: 42,
        minEpssForGate: -5,
        failOnCisaKev: false,
        __proto__: { polluted: true },
      },
    });
    const sanitized = sanitizeImportedWorkspace(raw);
    assert.equal(sanitized.policyConfig?.name, 'Strict Prod');
    assert.equal(sanitized.policyConfig?.maxCvssThreshold, 10);
    assert.equal(sanitized.policyConfig?.minEpssForGate, 0);
    assert.equal(sanitized.policyConfig?.failOnCisaKev, false);
    assert.equal(({}).polluted, undefined);
  });
});

describe('storage safety & schema migration (C3/C5/C6)', () => {
  it('clears only vulnlens-prefixed keys and preserves sibling apps on shared origins', () => {
    const store = new Map([
      ['vulnlens_cache', '1'],
      ['VulnLens:theme', 'dark'],
      ['other_app_session', 'keep-me'],
      ['github_pages_sibling', 'keep-me-too'],
    ]);
    const mockStorage = {
      get length() { return store.size; },
      key(i) { return [...store.keys()][i] ?? null; },
      removeItem(k) { store.delete(k); },
    };
    clearScopedWebStorage(mockStorage);
    assert.equal(store.has('vulnlens_cache'), false);
    assert.equal(store.has('VulnLens:theme'), false);
    assert.equal(store.get('other_app_session'), 'keep-me');
    assert.equal(store.get('github_pages_sibling'), 'keep-me-too');
  });

  it('migrates legacy 2.2.0 snapshots, drops malformed entries, and returns null on corrupt root', () => {
    assert.equal(migrateAndValidateWorkspaceSnapshot(null), null);
    assert.equal(migrateAndValidateWorkspaceSnapshot('corrupt'), null);
    assert.equal(migrateAndValidateWorkspaceSnapshot([]), null);

    const migrated = migrateAndValidateWorkspaceSnapshot({
      version: '2.2.0',
      userRole: 'not-a-role',
      alertCvssThreshold: 99,
      documents: [{ id: 'd1', filename: 'pom.xml' }, null, { bad: true }],
      findings: [{ id: 'f1', cveId: 'CVE-2021-44228', packageName: 'log4j' }, 'broken'],
    });
    assert.ok(migrated);
    assert.equal(migrated.version, WORKSPACE_SCHEMA_VERSION);
    assert.equal(migrated.userRole, 'dev');
    assert.equal(migrated.alertCvssThreshold, 8.0);
    assert.equal(migrated.documents.length, 1);
    assert.equal(migrated.findings.length, 1);
  });

  it('constructs WorkspaceConflictError with currentRevision', () => {
    const err = new WorkspaceConflictError(7);
    assert.equal(err.currentRevision, 7);
    assert.equal(err.name, 'WorkspaceConflictError');
  });
});
