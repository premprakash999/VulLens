#!/usr/bin/env node
/**
 * Runtime SPDX license compliance gate and Third-Party Notices generator.
 *
 * Audits every non-dev dependency in `package-lock.json` against an explicit
 * Apache-2.0-compatible SPDX allowlist (supporting OR / AND compound expressions)
 * and optionally emits a reproducible `THIRD_PARTY_NOTICES.md` file (`--out FILE`).
 */
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export const ALLOWED_SPDX_LICENSES = new Set([
  '0BSD',
  'Apache-2.0',
  'BlueOak-1.0.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'CC-BY-3.0',
  'CC-BY-4.0',
  'CC0-1.0',
  'ISC',
  'MIT',
  'MIT-0',
  'MPL-2.0',
  'OFL-1.1',
  'Python-2.0',
  'Unlicense',
  'WTFPL',
  'Zlib',
]);

/**
 * Evaluates simple, nested, and compound SPDX expressions with proper operator precedence:
 *   `(...)` > `AND` > `OR`
 * Examples:
 *   "MIT", "(MIT AND Zlib)", "(MPL-2.0 OR Apache-2.0)", "(MIT OR GPL-3.0) AND GPL-3.0" -> false
 */
export function isLicenseAllowed(rawExpression, allowSet = ALLOWED_SPDX_LICENSES) {
  if (typeof rawExpression !== 'string') return false;
  const trimmed = rawExpression.trim();
  if (!trimmed) return false;
  if (allowSet.has(trimmed)) return true;

  // Tokenize parentheses, AND/OR operators, and license identifiers
  const tokens = trimmed.match(/\(|\)|\bAND\b|\bOR\b|[^\s()]+/g);
  if (!tokens || tokens.length === 0) return false;

  let pos = 0;

  const parseOr = () => {
    let left = parseAnd();
    if (left === null) return null;
    while (pos < tokens.length && tokens[pos] === 'OR') {
      pos++;
      const right = parseAnd();
      if (right === null) return null;
      left = left || right;
    }
    return left;
  };

  const parseAnd = () => {
    let left = parsePrimary();
    if (left === null) return null;
    while (pos < tokens.length && tokens[pos] === 'AND') {
      pos++;
      const right = parsePrimary();
      if (right === null) return null;
      left = left && right;
    }
    return left;
  };

  const parsePrimary = () => {
    if (pos >= tokens.length) return null;
    const tok = tokens[pos];
    if (tok === '(') {
      pos++;
      const inner = parseOr();
      if (inner === null || tokens[pos] !== ')') return null;
      pos++;
      return inner;
    }
    if (tok === ')' || tok === 'AND' || tok === 'OR') return null;
    // Consume multi-word non-SPDX phrases like "SEE LICENSE IN LICENSE.md" as a single atom
    const parts = [tok];
    pos++;
    while (
      pos < tokens.length &&
      tokens[pos] !== ')' &&
      tokens[pos] !== '(' &&
      tokens[pos] !== 'AND' &&
      tokens[pos] !== 'OR'
    ) {
      parts.push(tokens[pos]);
      pos++;
    }
    const id = parts.join(' ');
    return allowSet.has(id);
  };

  const result = parseOr();
  return result === true && pos === tokens.length;
}

function normalizeLicenseField(raw) {
  if (typeof raw === 'string' && raw.trim()) return raw.trim();
  if (raw && typeof raw === 'object' && typeof raw.type === 'string') return raw.type.trim();
  if (Array.isArray(raw)) {
    const types = raw
      .map((item) => (typeof item === 'string' ? item : item?.type))
      .filter(Boolean);
    if (types.length > 0) return types.join(' OR ');
  }
  return '';
}

export function auditLockfileLicenses(lockObj, workspaceDir = process.cwd()) {
  const packages = lockObj?.packages || {};
  const entries = [];
  const violations = [];

  for (const [pkgPath, meta] of Object.entries(packages)) {
    if (!pkgPath || meta?.dev === true) continue;
    const name =
      meta?.name ||
      pkgPath
        .split('node_modules/')
        .pop() ||
      pkgPath;
    const version = meta?.version || 'unknown';
    let license = normalizeLicenseField(meta?.license || meta?.licenses);

    if (!license && workspaceDir) {
      const pkgJsonPath = path.join(workspaceDir, pkgPath, 'package.json');
      if (fs.existsSync(pkgJsonPath)) {
        try {
          const pkgJson = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8'));
          license = normalizeLicenseField(pkgJson.license || pkgJson.licenses);
        } catch {
          // leave empty so it triggers a violation
        }
      }
    }

    const record = { license: license || 'UNKNOWN', name, path: pkgPath, version };
    entries.push(record);
    if (!isLicenseAllowed(record.license)) {
      violations.push(record);
    }
  }

  entries.sort((a, b) => `${a.name}@${a.version}`.localeCompare(`${b.name}@${b.version}`));
  return { entries, violations };
}

function escapeNoticeCell(value) {
  return String(value ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`')
    .trim();
}

export function renderThirdPartyNoticesMarkdown(entries) {
  const seen = new Map();
  for (const entry of entries) {
    const key = `${entry.name}@${entry.version}`;
    if (!seen.has(key)) seen.set(key, entry);
  }
  const lines = [
    '# Third-Party Notices',
    '',
    'VulnLens bundles the following open-source runtime packages (verified automatically by `scripts/check-licenses.mjs`):',
    '',
    '| Package | Version | SPDX License |',
    '| --- | --- | --- |',
  ];
  for (const entry of seen.values()) {
    lines.push(
      `| \`${escapeNoticeCell(entry.name)}\` | \`${escapeNoticeCell(entry.version)}\` | \`${escapeNoticeCell(entry.license)}\` |`
    );
  }
  lines.push('');
  return lines.join('\n');
}

const isCliEntry =
  process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isCliEntry) {
  const lockPath = path.resolve(process.cwd(), 'package-lock.json');
  const lockObj = JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  const { entries, violations } = auditLockfileLicenses(lockObj, process.cwd());

  const outIdx = process.argv.indexOf('--out');
  if (outIdx >= 0 && process.argv[outIdx + 1]) {
    const outPath = path.resolve(process.cwd(), process.argv[outIdx + 1]);
    fs.writeFileSync(outPath, renderThirdPartyNoticesMarkdown(entries), 'utf8');
    console.log(`[Licenses] Wrote ${outPath}`);
  }

  if (violations.length > 0) {
    console.error(`[Licenses] FAIL — ${violations.length} disallowed/unknown runtime license(s):`);
    for (const v of violations) {
      console.error(`  - ${v.name}@${v.version}: ${v.license} (${v.path})`);
    }
    process.exit(1);
  }

  console.log(`[Licenses] PASS — ${entries.length} runtime package(s) match the permissive SPDX allowlist.`);
}
