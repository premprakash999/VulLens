import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { pathToFileURL } from 'node:url';

const REPO_ROOT = process.cwd();

test('action.yml pins every nested GitHub Action to a 40-char SHA and avoids shell interpolation of inputs', () => {
  const raw = fs.readFileSync(path.join(REPO_ROOT, 'action.yml'), 'utf8');
  assert.match(raw, /using:\s*'composite'/);

  // Every `uses:` inside action.yml must be SHA-pinned
  const usesMatches = [...raw.matchAll(/uses:\s*([^\s#]+)/g)].map((m) => m[1]);
  assert.ok(usesMatches.length >= 2, 'Expected at least setup-node and upload-sarif actions');
  for (const ref of usesMatches) {
    assert.match(
      ref,
      /@[0-9a-f]{40}$/i,
      `Nested action in action.yml must be pinned to a 40-char commit SHA: ${ref}`
    );
  }

  // Never interpolate `${{ inputs.* }}` directly inside bash run blocks (prevents script injection)
  const lines = raw.split(/\r?\n/);
  let inRunBlock = false;
  let runIndent = 0;
  for (const line of lines) {
    const runStart = /^(\s*)run:\s*\|/.exec(line);
    if (runStart) {
      inRunBlock = true;
      runIndent = runStart[1].length;
      continue;
    }
    if (inRunBlock) {
      const trimmed = line.trim();
      const indent = line.length - line.trimStart().length;
      if (trimmed && indent <= runIndent) {
        inRunBlock = false;
      } else {
        assert.equal(
          /\$\{\{\s*inputs\./.test(line),
          false,
          `Disallowed direct \${{ inputs.* }} shell interpolation in action.yml run block: ${line}`
        );
      }
    }
  }
});

test('vulnlens-cli emits valid SARIF 2.1.0 and Markdown summary when invoked from an external consumer repo', (t) => {
  const consumerDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnlens-consumer-'));
  t.after(() => fs.rmSync(consumerDir, { force: true, recursive: true }));

  fs.writeFileSync(
    path.join(consumerDir, 'package-lock.json'),
    JSON.stringify({
      name: 'consumer-demo',
      lockfileVersion: 3,
      packages: {
        '': { name: 'consumer-demo', version: '1.0.0' },
        'node_modules/lodash': { version: '4.17.20' },
      },
    })
  );

  execFileSync(
    process.execPath,
    [
      '--import',
      // --import takes a module specifier: an absolute Windows path (C:\...) must be a file:// URL.
      pathToFileURL(path.join(REPO_ROOT, 'scripts', 'ts-alias-loader.mjs')).href,
      path.join(REPO_ROOT, 'scripts', 'vulnlens-cli.mjs'),
      '--root',
      '.',
      '--offline',
      '--no-fail',
      '--out-sarif',
      'results.sarif',
      '--out-summary',
      'summary.md',
    ],
    { cwd: consumerDir, stdio: 'pipe' }
  );

  const sarif = JSON.parse(fs.readFileSync(path.join(consumerDir, 'results.sarif'), 'utf8'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, 'VulnLens');
  assert.equal(sarif.runs[0].tool.driver.version, '2.0.0');
  assert.ok(
    sarif.runs[0].results.some((r) => r.ruleId === 'CVE-2021-23337'),
    'Expected SARIF output to include CVE-2021-23337 for lodash 4.17.20'
  );

  const summary = fs.readFileSync(path.join(consumerDir, 'summary.md'), 'utf8');
  assert.match(summary, /## VulnLens Security Report/);
  assert.match(summary, /CVE-2021-23337/);
});
