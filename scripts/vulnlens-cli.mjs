#!/usr/bin/env node
/**
 * VulnLens unified CLI / CI scanner.
 *
 * Runs the exact same TypeScript engine as the browser workbench (33 parsers, CVSS vector
 * scoring, OSV + CISA KEV correlation, FIRST.org EPSS, policy-as-code).
 *
 *   npm run cli -- [--root DIR | --repo owner/repo [--branch B] | FILE...]
 *                  [--threshold 8.0] [--policy policy.json] [--offline]
 *                  [--format md|json|sarif|vex|upgrade] [--out FILE]
 *                  [--out-workspace FILE] [--out-summary FILE] [--no-fail]
 *                  [--with-tests] [--shell bash|powershell]   (for --format upgrade)
 *
 * Private repos: export GITHUB_PAT (never pass tokens as flags). Tokens are only sent to api.github.com.
 * Exit codes: 0 pass/warn, 1 policy FAIL, 2 usage or parse error.
 */
import fs from 'node:fs';
import path from 'node:path';

import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { parseSingleDocument } from '@/src/lib/document-service';
import { hydrateFindingsWithLiveEpss } from '@/src/lib/epss-client';
import {
  buildCycloneDxSbomVexPayload,
  buildSarifReportPayload,
  escapeMarkdownCell,
} from '@/src/lib/exporters';
import { isSupportedManifestPath, scanPublicGitHubRepo } from '@/src/lib/github-scanner';
import { setNetworkModeGuard } from '@/src/lib/network-guard';
import { matchBundledAdvisories, packageKey, queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import { DEFAULT_POLICY, evaluatePolicy, parsePolicyConfig } from '@/src/lib/policy-engine';
import { safeJsonParse, sanitizeTriageNotesMap } from '@/src/lib/sanitize';
import { WORKSPACE_SCHEMA_VERSION } from '@/src/lib/indexeddb';
import { buildUpgradeCommands, buildUpgradePlan } from '@/src/lib/upgrade-planner';

const argv = process.argv.slice(2);
const VALUE_FLAGS = new Set([
  '--root', '--repo', '--branch', '--threshold', '--policy', '--triage', '--format', '--out', '--out-sarif', '--out-workspace', '--out-summary',
  '--shell',
]);
const opt = (name, fallback = '') => {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : fallback;
};
const positional = argv.filter((a, i) => !a.startsWith('--') && !VALUE_FLAGS.has(argv[i - 1]));

const MAX_FILE_BYTES = 15 * 1024 * 1024;
const MAX_FILES = 500;
const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'target', 'build', '.venv', 'rust-engine', 'vendor',
  '__fixtures__', 'fixtures', 'testdata', 'test-fixtures', 'tests', 'e2e', 'ci-templates',
]);

const CWD = fs.realpathSync(process.cwd());
const OFFLINE = argv.includes('--offline');
const NO_FAIL = argv.includes('--no-fail');
const PAT = (process.env.GITHUB_PAT || process.env.GH_TOKEN || '').trim();
const rawThreshold = parseFloat(opt('--threshold', process.env.CVSS_THRESHOLD || ''));
const THRESHOLD = Number.isFinite(rawThreshold) ? Math.min(10, Math.max(0, rawThreshold)) : null;

function safeOutputPath(raw) {
  if (typeof raw !== 'string' || raw.includes('\0') || !raw.trim()) throw new Error('Invalid output path.');
  const resolved = path.resolve(CWD, raw);
  if (resolved !== CWD && !resolved.startsWith(CWD + path.sep)) {
    throw new Error(`Blocked output path outside workspace: ${raw}`);
  }
  return resolved;
}

/** Walks a directory without following symlinks, skipping vendored/build dirs. */
function walk(dir, out = [], depth = 0) {
  if (depth > 12 || out.length >= MAX_FILES) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (out.length >= MAX_FILES) break;
    if (entry.isSymbolicLink()) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(full, out, depth + 1);
    } else if (entry.isFile()) {
      const rel = path.relative(ROOT, full).split(path.sep).join('/');
      if (isSupportedManifestPath(rel)) out.push({ rel, full });
    }
  }
  return out;
}

let ROOT = CWD;
async function collectInputs() {
  const inputs = [];
  const repo = opt('--repo', process.env.VULNLENS_REPO || '');
  if (repo) {
    setNetworkModeGuard('LIVE_OSV');
    console.error(`[VulnLens] Fetching manifests from ${repo} (${PAT ? 'authenticated' : 'unauthenticated'})...`);
    const res = await scanPublicGitHubRepo(repo, undefined, AbortSignal.timeout(60_000), {
      token: PAT || undefined,
      forceRefresh: true,
    });
    for (const f of res.files) inputs.push({ name: `${res.repoFullName}/${f.filename}`, content: f.content });
    return { inputs, label: res.repoFullName };
  }
  if (positional.length > 0) {
    for (const f of positional) {
      const real = fs.realpathSync(path.resolve(f));
      if (fs.statSync(real).size > MAX_FILE_BYTES) {
        console.error(`Skipping ${f}: exceeds 15 MB`);
        continue;
      }
      inputs.push({ name: f.split(path.sep).join('/'), content: fs.readFileSync(real, 'utf8') });
    }
    return { inputs, label: path.basename(CWD) };
  }
  ROOT = fs.realpathSync(path.resolve(CWD, opt('--root', '.')));
  for (const { rel, full } of walk(ROOT)) {
    if (fs.statSync(full).size > MAX_FILE_BYTES) continue;
    inputs.push({ name: rel, content: fs.readFileSync(full, 'utf8') });
  }
  return { inputs, label: path.basename(ROOT) };
}

function loadTriageNotes(filePath) {
  if (!filePath) return {};
  const parsed = safeJsonParse(fs.readFileSync(path.resolve(CWD, filePath), 'utf8'));
  if (!parsed || typeof parsed !== 'object') return {};
  const raw = 'triageNotes' in parsed && parsed.triageNotes && typeof parsed.triageNotes === 'object'
    ? parsed.triageNotes
    : parsed;
  return sanitizeTriageNotesMap(raw);
}

async function main() {
  const { inputs, label } = await collectInputs();
  if (inputs.length === 0) {
    console.error('No supported manifests found.');
    process.exit(2);
  }

  const documents = [];
  const packages = [];
  const vits = [];
  const artifacts = [];
  for (const { name, content } of inputs) {
    const res = parseSingleDocument(name, content);
    if (!res.ok) {
      console.error(`Skipping ${name}: ${res.error}`);
      continue;
    }
    documents.push(res.value.doc);
    packages.push(...res.value.packages);
    vits.push(...res.value.vits);
    artifacts.push(...res.value.artifacts);
  }

  const mode = OFFLINE ? 'AIR_GAPPED' : 'LIVE_OSV';
  setNetworkModeGuard(mode);

  let advisoriesByPackageKey = new Map();
  let liveError = '';
  if (OFFLINE) {
    for (const pkg of packages) {
      if (pkg.ecosystem === 'Docker') continue;
      const k = packageKey(pkg.ecosystem, pkg.name, pkg.version);
      if (!advisoriesByPackageKey.has(k)) {
        const m = matchBundledAdvisories(pkg);
        if (m.length) advisoriesByPackageKey.set(k, m);
      }
    }
  } else {
    const osv = await queryVulnerabilitiesForPackages(packages, mode, () => {}, AbortSignal.timeout(120_000));
    advisoriesByPackageKey = osv.advisoriesByPackageKey;
    liveError = osv.errorMessage || '';
  }

  let findings = correlateWorkspaceFindings({
    packages, advisoriesByPackageKey, vitRecords: vits, artifactRecords: artifacts,
  });
  if (!OFFLINE) {
    try {
      findings = (await hydrateFindingsWithLiveEpss(findings, mode, AbortSignal.timeout(30_000))).findings;
    } catch (err) {
      console.error(`[VulnLens] EPSS enrichment skipped: ${err instanceof Error ? err.message : err}`);
    }
  }
  if (liveError) console.error(`[VulnLens] Warning: ${liveError}`);

  const policyPath = opt('--policy');
  let policy = policyPath
    ? parsePolicyConfig(safeJsonParse(fs.readFileSync(path.resolve(CWD, policyPath), 'utf8')))
    : DEFAULT_POLICY;
  if (THRESHOLD !== null) policy = { ...policy, maxCvssThreshold: THRESHOLD };
  const triageNotes = loadTriageNotes(opt('--triage'));
  const result = evaluatePolicy(findings, triageNotes, policy);

  const format = opt('--format', 'md');
  let output;
  if (format === 'json') output = JSON.stringify({ policy: result, findings, triageNotes }, null, 2);
  else if (format === 'sarif') output = JSON.stringify(buildSarifReportPayload(findings, triageNotes), null, 2);
  else if (format === 'vex') output = JSON.stringify(buildCycloneDxSbomVexPayload(packages, findings, triageNotes), null, 2);
  else if (format === 'upgrade') {
    // --with-tests: upgrade, run the tests, and roll back each upgrade whose install or tests fail.
    const shell = opt('--shell', 'bash') === 'powershell' ? 'powershell' : 'bash';
    output = buildUpgradeCommands(buildUpgradePlan(findings, { packages, triageNotes }), {
      shell,
      withTests: argv.includes('--with-tests'),
    });
  }
  else output = renderSummary(result, findings, documents.length, packages.length);

  const out = opt('--out');
  if (out) fs.writeFileSync(safeOutputPath(out), output + '\n');
  else console.log(output);

  const outSummary = opt('--out-summary');
  if (outSummary) fs.writeFileSync(safeOutputPath(outSummary), renderSummary(result, findings, documents.length, packages.length) + '\n');

  const outSarif = opt('--out-sarif');
  if (outSarif) {
    fs.writeFileSync(
      safeOutputPath(outSarif),
      JSON.stringify(buildSarifReportPayload(findings, triageNotes), null, 2) + '\n'
    );
  }

  const outWorkspace = opt('--out-workspace');
  if (outWorkspace) {
    const snapshot = {
      version: WORKSPACE_SCHEMA_VERSION,
      exportedAt: new Date().toISOString(),
      workspaceName: `VulnLens CI Scan (${label})`,
      networkMode: mode,
      alertCvssThreshold: policy.maxCvssThreshold,
      policyConfig: policy,
      documents,
      packages,
      vitRecords: vits,
      artifactRecords: artifacts,
      findings,
      triageNotes,
    };
    fs.writeFileSync(safeOutputPath(outWorkspace), JSON.stringify(snapshot, null, 2));
  }

  console.error(`[VulnLens] ${documents.length} manifest(s), ${packages.length} package(s), ${findings.length} finding(s) — policy ${result.status}`);
  if (result.status === 'FAIL' && !NO_FAIL) process.exit(1);
}

function renderSummary(result, findings, docCount, pkgCount) {
  const gate = result.status === 'FAIL' ? `BREACHED (${result.violations.length} violation(s))` : result.status === 'WARN' ? 'PASSED with warnings' : 'PASSED';
  return [
    '## VulnLens Security Report',
    '',
    `- **Manifests scanned:** ${docCount} (${pkgCount} packages)`,
    `- **Findings:** ${findings.length}`,
    `- **Policy gate (${escapeMarkdownCell(result.policyName)}):** ${gate}`,
    '',
    '| Severity | CVSS | EPSS | CVE | Package | Current → Fixed | Source |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...findings.slice(0, 200).map(
      (f) =>
        `| **${escapeMarkdownCell(f.severity)}** | ${f.cvssScore.toFixed(1)} | ${typeof f.epssScore === 'number' ? `${(f.epssScore * 100).toFixed(1)}%${f.epssSource === 'FIRST_LIVE' ? '' : '~'}` : 'n/a'} | \`${escapeMarkdownCell(f.cveId)}\` | \`${escapeMarkdownCell(f.packageName)}\` | \`${escapeMarkdownCell(f.manifestVersion || f.artifactVersion || '')}\` → \`${escapeMarkdownCell(f.fixedVersion || 'verify')}\` | \`${escapeMarkdownCell(f.manifestSource || f.artifactSource || '')}\` |`
    ),
    '',
    ...result.violations.slice(0, 50).map((v) => `- [${v.rule}] ${escapeMarkdownCell(v.cveId)} ${escapeMarkdownCell(v.packageName)}: ${escapeMarkdownCell(v.reason)}`),
    '',
    '> Import `vulnlens-ci-workspace.json` into the VulnLens workbench for interactive triage.',
  ].join('\n');
}

main().catch((err) => {
  const raw = err instanceof Error ? err.message : String(err);
  console.error('[VulnLens] Scan error:', PAT ? raw.split(PAT).join('[REDACTED_PAT]') : raw);
  process.exit(2);
});
