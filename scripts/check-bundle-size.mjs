#!/usr/bin/env node
/**
 * Bundle size budget check. Run after `npm run build`:
 *
 *   node scripts/check-bundle-size.mjs [--dist dist] [--budget scripts/bundle-budget.json]
 *
 * Measures gzipped sizes of:
 *   - initial JS: the entry script plus every <link rel="modulepreload"> in dist/index.html,
 *     i.e. what every visitor downloads before the app can start;
 *   - initial CSS: stylesheets linked from dist/index.html;
 *   - the largest single JS chunk (lazy chunks included).
 * Also fails if a chunk listed in `lazyOnlyChunks` (e.g. the PDF library) is loaded up-front.
 *
 * Exits 1 when any budget is exceeded, so CI blocks the change.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { basename, join, resolve, sep } from 'node:path';
import { gzipSync } from 'node:zlib';

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const distDir = resolve(arg('--dist', 'dist'));
const budgetPath = resolve(arg('--budget', 'scripts/bundle-budget.json'));
const budget = JSON.parse(readFileSync(budgetPath, 'utf8'));

const gzipSize = (file) => gzipSync(readFileSync(file), { level: 9 }).length;
const kb = (bytes) => `${(bytes / 1000).toFixed(1)} kB`;

let html;
try {
  html = readFileSync(join(distDir, 'index.html'), 'utf8');
} catch {
  console.error(`check-bundle-size: ${join(distDir, 'index.html')} not found. Run \`npm run build\` first.`);
  process.exit(2);
}

/** Resolves "/assets/x.js", "./assets/x.js" or "assets/x.js" strictly inside distDir. */
function assetPath(ref) {
  const resolved = resolve(distDir, ref.replace(/^(\.\/|\/)/, ''));
  if (resolved !== distDir && !resolved.startsWith(distDir + sep)) {
    throw new Error(`Blocked asset reference outside dist directory: ${ref}`);
  }
  return resolved;
}

// Read-only size measurement of our own build output (not a sanitizer).
// Uses simple delimiter scanning instead of an HTML tag regex to avoid CodeQL js/bad-tag-filter noise.
const initialJs = new Set();
const initialCss = new Set();
const attr = (tag, name) => new RegExp(`\\b${name}\\s*=\\s*["']([^"']+)["']`, 'i').exec(tag)?.[1];
for (const segment of html.split('<').slice(1)) {
  const closeIdx = segment.indexOf('>');
  if (closeIdx === -1) continue;
  const tagBody = segment.slice(0, closeIdx).trim();
  const spaceIdx = tagBody.search(/\s/);
  const tagName = (spaceIdx === -1 ? tagBody : tagBody.slice(0, spaceIdx)).toLowerCase();
  if (tagName !== 'script' && tagName !== 'link') continue;
  const ref = attr(tagBody, 'src') ?? attr(tagBody, 'href');
  if (!ref || /^(https?:)?\/\//i.test(ref)) continue;
  const rel = (attr(tagBody, 'rel') ?? '').toLowerCase();
  const type = (attr(tagBody, 'type') ?? '').toLowerCase();
  if (tagName === 'script' && type === 'module') initialJs.add(ref);
  else if (rel === 'modulepreload') initialJs.add(ref);
  else if (rel === 'stylesheet') initialCss.add(ref);
}

const sum = (refs) => [...refs].reduce((total, ref) => total + gzipSize(assetPath(ref)), 0);
const initialJsBytes = sum(initialJs);
const initialCssBytes = sum(initialCss);

const assetsDir = join(distDir, 'assets');
const jsChunks = readdirSync(assetsDir)
  .filter((f) => f.endsWith('.js'))
  .map((f) => ({ name: f, bytes: gzipSize(join(assetsDir, f)) }))
  .sort((a, b) => b.bytes - a.bytes);
const largest = jsChunks[0] ?? { name: '(none)', bytes: 0 };

const failures = [];
const rows = [];
function check(label, actual, limit, detail = '') {
  const ok = actual <= limit;
  rows.push(`${ok ? 'PASS' : 'FAIL'}  ${label.padEnd(22)} ${kb(actual).padStart(10)} / ${kb(limit)}${detail}`);
  if (!ok) failures.push(`${label} is ${kb(actual)}, over the ${kb(limit)} budget`);
}

check('Initial JS (gzip)', initialJsBytes, budget.initialJsGzipBytes, `  [${initialJs.size} files]`);
check('Initial CSS (gzip)', initialCssBytes, budget.initialCssGzipBytes);
check('Largest chunk (gzip)', largest.bytes, budget.largestChunkGzipBytes, `  [${largest.name}]`);

for (const lazyName of budget.lazyOnlyChunks ?? []) {
  const leaked = [...initialJs].find((ref) => basename(ref).startsWith(`${lazyName}-`));
  if (leaked) {
    rows.push(`FAIL  ${`${lazyName} lazy-only`.padEnd(22)} loaded on first paint via ${leaked}`);
    failures.push(`${lazyName} must only load on demand but is in the initial bundle (${leaked})`);
  } else {
    rows.push(`PASS  ${`${lazyName} lazy-only`.padEnd(22)} not in initial bundle`);
  }
}

console.log('Bundle size budget');
console.log(rows.join('\n'));
console.log('\nLargest JS chunks (gzip):');
for (const c of jsChunks.slice(0, 5)) console.log(`  ${kb(c.bytes).padStart(10)}  ${c.name}`);

if (failures.length > 0) {
  console.error(`\nBundle budget exceeded:\n  - ${failures.join('\n  - ')}`);
  console.error(`If the growth is intentional, raise the limit in ${budgetPath} and explain why in the PR.`);
  process.exit(1);
}
console.log('\nAll bundle budgets met.');
