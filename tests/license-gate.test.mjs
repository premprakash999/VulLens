import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';

import {
  auditLockfileLicenses,
  isLicenseAllowed,
  renderThirdPartyNoticesMarkdown,
} from '../scripts/check-licenses.mjs';

test('SPDX expression evaluator handles single, OR, and AND licenses and blocks copyleft/unknown', () => {
  assert.equal(isLicenseAllowed('MIT'), true);
  assert.equal(isLicenseAllowed('(MIT AND Zlib)'), true);
  assert.equal(isLicenseAllowed('(GPL-3.0-only OR Apache-2.0)'), true);
  assert.equal(isLicenseAllowed('MIT OR SEE LICENSE IN FEEL-FREE.md'), true);

  assert.equal(isLicenseAllowed('GPL-3.0-only'), false);
  assert.equal(isLicenseAllowed('AGPL-3.0-or-later'), false);
  assert.equal(isLicenseAllowed('(MIT AND GPL-3.0-only)'), false);
  assert.equal(isLicenseAllowed('UNLICENSED'), false);
  assert.equal(isLicenseAllowed(''), false);
});

test('current repository package-lock.json passes runtime license audit and renders notices markdown', () => {
  const lockObj = JSON.parse(
    fs.readFileSync(path.resolve(process.cwd(), 'package-lock.json'), 'utf8')
  );
  const { entries, violations } = auditLockfileLicenses(lockObj, process.cwd());
  assert.equal(violations.length, 0, `Unexpected license violations: ${JSON.stringify(violations)}`);
  assert.ok(entries.length > 10);

  const md = renderThirdPartyNoticesMarkdown(entries);
  assert.match(md, /# Third-Party Notices/);
  assert.match(md, /react/);
});

test('auditLockfileLicenses flags disallowed runtime licenses while ignoring dev-only packages', () => {
  const syntheticLock = {
    packages: {
      '': { name: 'app', version: '1.0.0' },
      'node_modules/good-lib': { license: 'Apache-2.0', version: '2.1.0' },
      'node_modules/dev-gpl-tool': { dev: true, license: 'GPL-3.0-only', version: '1.0.0' },
      'node_modules/bad-runtime': { license: 'AGPL-3.0-only', version: '0.9.0' },
    },
  };
  const { entries, violations } = auditLockfileLicenses(syntheticLock, '');
  assert.equal(entries.length, 2);
  assert.equal(violations.length, 1);
  assert.equal(violations[0].name, 'bad-runtime');
});
