import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { pathToFileURL } from 'node:url';

const REPO_ROOT = process.cwd();
const A2_PROFILE = 'AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W';

// lodash 4.17.20: CVE-2021-23337, CVSS 7.2 (High). With an A2 profile its AIVSS is 9.5.
let dir;
before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnlens-aivss-cli-'));
  fs.writeFileSync(
    path.join(dir, 'package-lock.json'),
    JSON.stringify({
      name: 'agent-app',
      lockfileVersion: 3,
      packages: { '': { name: 'agent-app', version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.20' } },
    })
  );
  fs.writeFileSync(path.join(dir, 'policy.json'), JSON.stringify({ name: 'Agentic', maxCvssThreshold: 10, maxAivssThreshold: 9.0 }));
});
after(() => fs.rmSync(dir, { force: true, recursive: true }));

function cli(...args) {
  const env = { ...process.env };
  delete env.AIVSS_THRESHOLD;
  delete env.VULNLENS_AGENTIC_PROFILE;
  const res = spawnSync(
    process.execPath,
    [
      '--import',
      pathToFileURL(path.join(REPO_ROOT, 'scripts', 'ts-alias-loader.mjs')).href,
      path.join(REPO_ROOT, 'scripts', 'vulnlens-cli.mjs'),
      '--root',
      '.',
      '--offline',
      '--threshold',
      '10',
      '--format',
      'json',
      ...args,
    ],
    { cwd: dir, encoding: 'utf8', env }
  );
  let report = null;
  try {
    report = JSON.parse(res.stdout);
  } catch {
    /* usage errors print no JSON */
  }
  return { code: res.status, stderr: res.stderr, report };
}

const aivssViolations = (report) => report.policy.violations.filter((v) => v.rule === 'AIVSS_THRESHOLD');

describe('vulnlens-cli --aivss-threshold', () => {
  it('fails the gate when AIVSS reaches the threshold', () => {
    const { code, report } = cli('--agentic-profile', A2_PROFILE, '--aivss-threshold', '9.0');
    assert.equal(code, 1);
    assert.equal(report.policy.status, 'FAIL');
    assert.equal(aivssViolations(report).length, 1);
    assert.match(aivssViolations(report)[0].reason, /AIVSS 9\.5 ≥ 9/);
  });

  it('passes when AIVSS stays below the threshold', () => {
    const { code, report } = cli('--agentic-profile', A2_PROFILE, '--aivss-threshold', '9.6');
    assert.equal(code, 0);
    assert.equal(aivssViolations(report).length, 0);
  });

  it('overrides the policy file, and 0 turns the AIVSS gate off', () => {
    assert.equal(cli('--policy', 'policy.json', '--agentic-profile', A2_PROFILE).code, 1);
    const off = cli('--policy', 'policy.json', '--agentic-profile', A2_PROFILE, '--aivss-threshold', '0');
    assert.equal(off.code, 0);
    assert.equal(aivssViolations(off.report).length, 0);
  });

  it('reads AIVSS_THRESHOLD from the environment', () => {
    const env = { ...process.env, AIVSS_THRESHOLD: '9.0', VULNLENS_AGENTIC_PROFILE: A2_PROFILE };
    const res = spawnSync(
      process.execPath,
      [
        '--import',
        pathToFileURL(path.join(REPO_ROOT, 'scripts', 'ts-alias-loader.mjs')).href,
        path.join(REPO_ROOT, 'scripts', 'vulnlens-cli.mjs'),
        '--root',
        '.',
        '--offline',
        '--threshold',
        '10',
        '--format',
        'json',
      ],
      { cwd: dir, encoding: 'utf8', env }
    );
    assert.equal(res.status, 1);
  });

  it('rejects a value that is not a number from 0 to 10 as a usage error (exit 2)', () => {
    for (const bad of ['high', '11', '-1', 'NaN']) {
      const { code, stderr } = cli('--agentic-profile', A2_PROFILE, '--aivss-threshold', bad);
      assert.equal(code, 2, bad);
      assert.match(stderr, /Invalid --aivss-threshold/);
    }
  });

  it('warns that the AIVSS gate is inactive without an agentic profile', () => {
    const { code, stderr } = cli('--aivss-threshold', '9.0');
    assert.equal(code, 0);
    assert.match(stderr, /AIVSS gate \(max 9\) is inactive without --agentic-profile/);
  });
});

describe('action.yml AIVSS inputs', () => {
  const raw = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');

  it('declares agentic-profile and aivss-threshold inputs', () => {
    assert.match(raw, /^ {2}agentic-profile:\s*$/m);
    assert.match(raw, /^ {2}aivss-threshold:\s*$/m);
  });

  it('passes them to the CLI through environment variables, not shell interpolation', () => {
    assert.match(raw, /INPUT_AGENTIC_PROFILE: \$\{\{ inputs\.agentic-profile \}\}/);
    assert.match(raw, /INPUT_AIVSS_THRESHOLD: \$\{\{ inputs\.aivss-threshold \}\}/);
    assert.match(raw, /ARGS\+=\(--agentic-profile "\$\{INPUT_AGENTIC_PROFILE\}"\)/);
    assert.match(raw, /ARGS\+=\(--aivss-threshold "\$\{INPUT_AIVSS_THRESHOLD\}"\)/);
  });
});
