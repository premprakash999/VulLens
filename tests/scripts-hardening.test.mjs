import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { formatAivssScore, resolveAgenticProfile } from '@/src/lib/aivss';
import { LIFECYCLE_META, SEVERITY_TEXT } from '@/src/lib/finding-display';
import { isLicenseAllowed, renderThirdPartyNoticesMarkdown } from '../scripts/check-licenses.mjs';
import { startStaticServer } from '../scripts/serve.mjs';

const REPO_ROOT = process.cwd();
const LOADER_URL = pathToFileURL(path.join(REPO_ROOT, 'scripts', 'ts-alias-loader.mjs')).href;
const CLI_PATH = path.join(REPO_ROOT, 'scripts', 'vulnlens-cli.mjs');

test('check-licenses: recursive-descent SPDX parser enforces parentheses and AND/OR precedence', () => {
  assert.equal(isLicenseAllowed('(MIT OR GPL-3.0) AND GPL-3.0'), false);
  assert.equal(isLicenseAllowed('(MIT AND Apache-2.0) OR GPL-3.0'), true);
  assert.equal(isLicenseAllowed('((MIT AND ISC) OR (Apache-2.0 AND BSD-3-Clause))'), true);
  assert.equal(isLicenseAllowed('MIT AND (Apache-2.0 OR GPL-3.0)'), true);
  assert.equal(isLicenseAllowed('MIT AND (GPL-3.0 OR AGPL-3.0)'), false);
  assert.equal(isLicenseAllowed('(MIT OR GPL-3.0'), false);
  assert.equal(isLicenseAllowed('MIT)'), false);
  assert.equal(isLicenseAllowed('AND MIT'), false);

  const md = renderThirdPartyNoticesMarkdown([
    { name: 'evil|pkg`name', version: '1.0.0', license: 'MIT' },
  ]);
  assert.match(md, /evil\\\|pkg\\`name/);
});

test('serve.mjs: startStaticServer rejects out-of-range or non-integer ports', async () => {
  await assert.rejects(() => startStaticServer({ rootDir: REPO_ROOT, port: -1 }), RangeError);
  await assert.rejects(() => startStaticServer({ rootDir: REPO_ROOT, port: 70000 }), RangeError);
  await assert.rejects(() => startStaticServer({ rootDir: REPO_ROOT, port: Number.NaN }), RangeError);
});

test('vulnlens-cli: --help prints usage and exits 0; --repo + --offline and invalid flags exit 2', () => {
  const helpOut = execFileSync(process.execPath, ['--import', LOADER_URL, CLI_PATH, '--help'], {
    encoding: 'utf8',
  });
  assert.match(helpOut, /--agentic-profile/);

  assert.throws(
    () =>
      execFileSync(
        process.execPath,
        ['--import', LOADER_URL, CLI_PATH, '--repo', 'octocat/hello-world', '--offline'],
        { stdio: 'pipe' }
      ),
    (err) => err.status === 2 && /Cannot combine --repo with --offline/.test(String(err.stderr))
  );

  assert.throws(
    () =>
      execFileSync(
        process.execPath,
        ['--import', LOADER_URL, CLI_PATH, '--agentic-profile', 'NOT_A_VECTOR', '--offline'],
        { stdio: 'pipe' }
      ),
    (err) => err.status === 2 && /Invalid --agentic-profile/.test(String(err.stderr))
  );
});

test('vulnlens-cli: --agentic-profile emits AIVSS metadata in CSV, SARIF, and workspace snapshot', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnlens-cli-aivss-'));
  t.after(() => fs.rmSync(dir, { force: true, recursive: true }));

  fs.writeFileSync(
    path.join(dir, 'package-lock.json'),
    JSON.stringify({
      name: 'agent-cli-demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'agent-cli-demo', version: '1.0.0' },
        'node_modules/lodash': { version: '4.17.20' },
      },
    })
  );

  const vector = 'AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W';
  const csvOut = execFileSync(
    process.execPath,
    [
      '--import',
      LOADER_URL,
      CLI_PATH,
      '--root',
      '.',
      '--offline',
      '--no-fail',
      '--agentic-profile',
      vector,
      '--format',
      'csv',
      '--out-sarif',
      'aivss.sarif',
      '--out-workspace',
      'workspace.json',
    ],
    { cwd: dir, encoding: 'utf8' }
  );

  assert.match(csvOut, /^Severity,CVSS,AIVSS,AIVSS Effect Class,AIVSS Vector,CVE,/);
  assert.match(csvOut, /,A2,AIVSS:1\.0\/LC:I\/CP:C\/AP:C\/RH:N\/ES:W,/);

  const sarif = JSON.parse(fs.readFileSync(path.join(dir, 'aivss.sarif'), 'utf8'));
  assert.equal(sarif.runs[0].results[0].properties.aivssEffectClass, 'A2');
  assert.equal(sarif.runs[0].results[0].properties.aivssVector, vector);

  const snapshot = JSON.parse(fs.readFileSync(path.join(dir, 'workspace.json'), 'utf8'));
  assert.equal(snapshot.agenticProfile?.vector, vector);
});

test('canonical helpers: resolveAgenticProfile, formatAivssScore, and finding-display registries', () => {
  assert.equal(resolveAgenticProfile(null), null);
  assert.equal(resolveAgenticProfile('invalid'), null);
  const p = resolveAgenticProfile({ vector: 'AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W' });
  assert.equal(p?.lc, 'I');
  assert.equal(p?.cp, 'C');

  assert.equal(formatAivssScore({ provisional: false, aivss: 8.2, aivssMin: 8.2, aivssMax: 8.2 }), '8.2');
  assert.equal(formatAivssScore({ provisional: true, aivss: 7.5, aivssMin: 7.1, aivssMax: 8.4 }), '7.1–8.4');
  assert.equal(
    formatAivssScore({ provisional: true, aivss: 7.5, aivssMin: 7.1, aivssMax: 8.4 }, '-'),
    '7.1-8.4'
  );

  assert.ok(SEVERITY_TEXT.CRITICAL.includes('rose'));
  assert.equal(LIFECYCLE_META.PREDICTED_EARLY.short, 'Predicted Early');
  assert.equal(LIFECYCLE_META.ACTIVE_VIT.label, 'Active ServiceNow VIT');
});
