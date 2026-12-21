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
import { sanitizeImportedWorkspace } from '@/src/lib/sanitize';

describe('CVSS calculator', () => {
  it('scores canonical vectors', () => {
    assert.equal(calculateCvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')?.score, 9.8);
    assert.equal(calculateCvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H')?.score, 10);
    assert.equal(calculateCvssBaseScore('garbage'), null);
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
