#!/usr/bin/env node
/**
 * VulnLens unified CLI / CI scanner.
 *
 * Runs the exact same TypeScript engine as the browser workbench (34 parsers, CVSS v3/v4 vector
 * scoring, OWASP AIVSS v1.0, OSV + CISA KEV correlation, FIRST.org EPSS, policy-as-code).
 *
 *   npm run cli -- [--root DIR | --repo owner/repo [--branch B] | FILE...]
 *                  [--threshold 8.0] [--policy policy.json] [--offline]
 *                  [--agentic-profile AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W] [--aivss-threshold 9.0]
 *                  [--format md|json|sarif|vex|csv|upgrade] [--out FILE]
 *                  [--out-sarif FILE] [--out-workspace FILE] [--out-summary FILE]
 *                  [--no-fail] [--with-tests] [--shell bash|powershell]
 *
 * Private repos: export GITHUB_PAT (never pass tokens as flags). Tokens are only sent to api.github.com.
 * Exit codes: 0 pass/warn, 1 policy FAIL, 2 usage or parse error.
 */
import fs from 'node:fs';
import path from 'node:path';

import { assessRepoFinding, formatAivssScore, parseAivssVector, resolveAgenticProfile } from '@/src/lib/aivss';
import {
  buildBaselineDocument,
  parseBaselineDocument,
  partitionFindingsByBaseline,
} from '@/src/lib/baseline';
import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { parseSingleDocument } from '@/src/lib/document-service';
import { hydrateFindingsWithLiveEpss } from '@/src/lib/epss-client';
import {
  buildCycloneDxSbomVexPayload,
  buildFindingsCsvString,
  buildSarifReportPayload,
  escapeMarkdownCell,
} from '@/src/lib/exporters';
import { isSupportedManifestPath, scanPublicGitHubRepo } from '@/src/lib/github-scanner';
import { WORKSPACE_SCHEMA_VERSION } from '@/src/lib/indexeddb';
import { setNetworkModeGuard } from '@/src/lib/network-guard';
import { matchBundledAdvisories, packageKey, queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import { DEFAULT_POLICY, evaluatePolicy, parsePolicyConfig } from '@/src/lib/policy-engine';
import { MAX_LOCAL_FILE_BYTES, safeJsonParse, sanitizeTriageNotesMap } from '@/src/lib/sanitize';
import { buildUpgradeCommands, buildUpgradePlan } from '@/src/lib/upgrade-planner';
import { buildOpenVexDocument, parseVexDocumentToTriageNotes } from '@/src/lib/vex-governance';

const argv = process.argv.slice(2);
if (argv.includes('--help') || argv.includes('-h')) {
  console.log(`VulnLens CLI — Zero-Backend Vulnerability & OWASP AIVSS v1.0 Scanner

Usage:
  npm run cli -- [--root DIR | --repo owner/repo [--branch B] | FILE...]
                 [--threshold 8.0] [--policy policy.json] [--triage notes.json]
                 [--baseline .vulnlens-baseline.json] [--write-baseline FILE]
                 [--vex .vulnlens-vex.json]
                 [--agentic-profile AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W]
                 [--aivss-threshold 9.0]   (0 turns the AIVSS gate off)
                 [--offline] [--format md|json|sarif|vex|openvex|csv|upgrade]
                 [--out FILE] [--out-sarif FILE] [--out-summary FILE]
                 [--out-workspace FILE] [--no-fail]
                 [--with-tests] [--shell bash|powershell]

Exit codes: 0 PASS/WARN, 1 Policy FAIL, 2 Usage or parse error.`);
  process.exit(0);
}

const VALUE_FLAGS = new Set([
  '--root',
  '--repo',
  '--branch',
  '--threshold',
  '--policy',
  '--triage',
  '--baseline',
  '--write-baseline',
  '--vex',
  '--agentic-profile',
  '--aivss-threshold',
  '--format',
  '--out',
  '--out-sarif',
  '--out-workspace',
  '--out-summary',
  '--shell',
]);
const opt = (name, fallback = '') => {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] && !argv[i + 1].startsWith('--') ? argv[i + 1] : fallback;
};
const positional = argv.filter((a, i) => !a.startsWith('--') && !VALUE_FLAGS.has(argv[i - 1]));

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

/**
 * --aivss-threshold N (or AIVSS_THRESHOLD): overrides the policy's OWASP AIVSS gate. 0.1-10 sets
 * it, 0 turns it off. Unlike a typo in a report option, a bad value here would silently disable a
 * security gate, so it is a usage error.
 */
function resolveCliAivssThreshold() {
  const raw = opt('--aivss-threshold', process.env.AIVSS_THRESHOLD || '').trim();
  if (!raw) return undefined;
  const value = Number(raw);
  if (!Number.isFinite(value) || value < 0 || value > 10) {
    throw new Error(`Invalid --aivss-threshold "${raw}": expected a number from 0 to 10 (0 turns the AIVSS gate off).`);
  }
  return Number(value.toFixed(1));
}

function resolveCliAgenticProfile() {
  const rawVector = opt('--agentic-profile', process.env.VULNLENS_AGENTIC_PROFILE || '').trim();
  if (!rawVector) return null;
  const parsed = parseAivssVector(rawVector);
  if (!parsed.ok) {
    throw new Error(`Invalid --agentic-profile vector "${rawVector}": ${parsed.error}`);
  }
  return { vector: rawVector, updatedAt: new Date().toISOString() };
}

function safeOutputPath(raw) {
  if (typeof raw !== 'string' || raw.includes('\0') || !raw.trim()) throw new Error('Invalid output path.');
  const resolved = path.resolve(CWD, raw);
  if (resolved !== CWD && !resolved.startsWith(CWD + path.sep)) {
    throw new Error(`Blocked output path outside workspace: ${raw}`);
  }
  // Verify the nearest existing ancestor is not a symlink escaping CWD
  let ancestor = path.dirname(resolved);
  while (ancestor && !fs.existsSync(ancestor)) {
    const parent = path.dirname(ancestor);
    if (parent === ancestor) break;
    ancestor = parent;
  }
  if (fs.existsSync(ancestor)) {
    const realAncestor = fs.realpathSync(ancestor);
    if (realAncestor !== CWD && !realAncestor.startsWith(CWD + path.sep)) {
      throw new Error(`Blocked output path via symlink outside workspace: ${raw}`);
    }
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
    if (OFFLINE) {
      throw new Error('Cannot combine --repo with --offline (Air-Gap mode blocks remote GitHub fetches).');
    }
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
      if (fs.statSync(real).size > MAX_LOCAL_FILE_BYTES) {
        console.error(`Skipping ${f}: exceeds 15 MB`);
        continue;
      }
      inputs.push({ name: f.split(path.sep).join('/'), content: fs.readFileSync(real, 'utf8') });
    }
    return { inputs, label: path.basename(CWD) };
  }
  ROOT = fs.realpathSync(path.resolve(CWD, opt('--root', '.')));
  for (const { rel, full } of walk(ROOT)) {
    if (fs.statSync(full).size > MAX_LOCAL_FILE_BYTES) continue;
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

/** Strategy map for CLI output formats (all sharing the same evaluated context). */
const OUTPUT_FORMATTERS = Object.freeze({
  json: ({ result, findings, triageNotes, agenticProfile, baselineDelta }) =>
    JSON.stringify(
      {
        policy: result,
        findings,
        triageNotes,
        ...(agenticProfile ? { agenticProfile } : {}),
        ...(baselineDelta
          ? {
              baseline: {
                newCount: baselineDelta.newFindings.length,
                baselinedCount: baselineDelta.baselinedFindings.length,
                resolvedCount: baselineDelta.resolvedFingerprints.length,
                newFindingIds: baselineDelta.newFindings.map((f) => f.id),
              },
            }
          : {}),
      },
      null,
      2
    ),
  sarif: ({ findings, triageNotes, agenticProfile }) =>
    JSON.stringify(buildSarifReportPayload(findings, triageNotes, agenticProfile), null, 2),
  vex: ({ packages, findings, triageNotes, agenticProfile }) =>
    JSON.stringify(buildCycloneDxSbomVexPayload(packages, findings, triageNotes, agenticProfile), null, 2),
  openvex: ({ findings, triageNotes }) =>
    JSON.stringify(buildOpenVexDocument(findings, triageNotes), null, 2),
  csv: ({ findings, triageNotes, agenticProfile }) =>
    buildFindingsCsvString(findings, triageNotes, agenticProfile),
  upgrade: ({ findings, packages, triageNotes }) => {
    const shell = opt('--shell', 'bash') === 'powershell' ? 'powershell' : 'bash';
    return buildUpgradeCommands(buildUpgradePlan(findings, { packages, triageNotes }), {
      shell,
      withTests: argv.includes('--with-tests'),
    });
  },
  md: ({ result, gateFindings, docCount, pkgCount, agenticProfile, baselineDelta }) =>
    renderSummary(result, gateFindings, docCount, pkgCount, agenticProfile, baselineDelta),
});

async function main() {
  const agenticProfile = resolveCliAgenticProfile();
  const aivssThreshold = resolveCliAivssThreshold();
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
  if (aivssThreshold !== undefined) {
    // Re-validated like a policy file value: 0 removes the AIVSS gate.
    policy = parsePolicyConfig({ ...policy, maxAivssThreshold: aivssThreshold });
  }
  if (policy.maxAivssThreshold && !agenticProfile) {
    console.error(
      `[VulnLens] Warning: the AIVSS gate (max ${policy.maxAivssThreshold}) is inactive without --agentic-profile.`
    );
  }

  // Repo-checked-in VEX waivers (.vulnlens-vex.json) are applied only when named with --vex. Loading
  // them automatically would let a pull request waive its own new findings by adding the file.
  let vexNotes = {};
  const explicitVex = opt('--vex');
  if (explicitVex) {
    vexNotes = parseVexDocumentToTriageNotes(fs.readFileSync(path.resolve(CWD, explicitVex), 'utf8'), findings);
    const waivers = Object.values(vexNotes).filter(
      (n) => n.status === 'FALSE_POSITIVE' || n.status === 'MITIGATED' || n.status === 'ACCEPTED_RISK'
    ).length;
    console.error(
      `[VulnLens] Applied ${Object.keys(vexNotes).length} VEX statement(s) from ${explicitVex} (${waivers} waiver(s)).`
    );
  } else if (fs.existsSync(path.join(ROOT, '.vulnlens-vex.json'))) {
    console.error('[VulnLens] Found .vulnlens-vex.json but did not apply it. Pass --vex .vulnlens-vex.json to use its waivers.');
  }
  const triageNotes = { ...vexNotes, ...loadTriageNotes(opt('--triage')) };

  // Optional PR Delta Baseline: the policy gate (and the Markdown summary) sees only net-new findings.
  // Every other report keeps all findings, so a SARIF upload does not close existing alerts and the
  // SBOM/VEX output still lists known vulnerabilities.
  const writeBaselinePath = opt('--write-baseline');
  if (writeBaselinePath) {
    fs.writeFileSync(
      safeOutputPath(writeBaselinePath),
      JSON.stringify(buildBaselineDocument(findings, label), null, 2) + '\n'
    );
  }
  const baselinePath = opt('--baseline');
  let baselineDelta = null;
  let gateFindings = findings;
  if (baselinePath) {
    const baselineDoc = parseBaselineDocument(fs.readFileSync(path.resolve(CWD, baselinePath), 'utf8'));
    baselineDelta = partitionFindingsByBaseline(findings, baselineDoc);
    gateFindings = baselineDelta.newFindings;
  }

  const result = evaluatePolicy(gateFindings, triageNotes, policy, undefined, agenticProfile);

  const format = opt('--format', 'md');
  const formatter = OUTPUT_FORMATTERS[format];
  if (!formatter) {
    throw new Error(`Unsupported --format "${format}". Expected one of: ${Object.keys(OUTPUT_FORMATTERS).join(', ')}.`);
  }
  const output = formatter({
    result,
    findings,
    gateFindings,
    packages,
    triageNotes,
    agenticProfile,
    baselineDelta,
    docCount: documents.length,
    pkgCount: packages.length,
  });

  const out = opt('--out');
  if (out) fs.writeFileSync(safeOutputPath(out), output + '\n');
  else console.log(output);

  const outSummary = opt('--out-summary');
  if (outSummary) {
    fs.writeFileSync(
      safeOutputPath(outSummary),
      renderSummary(result, gateFindings, documents.length, packages.length, agenticProfile, baselineDelta) + '\n'
    );
  }

  const outSarif = opt('--out-sarif');
  if (outSarif) {
    fs.writeFileSync(
      safeOutputPath(outSarif),
      JSON.stringify(buildSarifReportPayload(findings, triageNotes, agenticProfile), null, 2) + '\n'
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
      ...(agenticProfile ? { agenticProfile } : {}),
      documents,
      packages,
      vitRecords: vits,
      artifactRecords: artifacts,
      findings,
      triageNotes,
    };
    fs.writeFileSync(safeOutputPath(outWorkspace), JSON.stringify(snapshot, null, 2));
  }

  const deltaLabel = baselineDelta
    ? ` (${baselineDelta.newFindings.length} new, ${baselineDelta.baselinedFindings.length} baselined, ${baselineDelta.resolvedFingerprints.length} resolved)`
    : '';
  console.error(`[VulnLens] ${documents.length} manifest(s), ${packages.length} package(s), ${findings.length} finding(s)${deltaLabel} — policy ${result.status}`);
  if (result.status === 'FAIL' && !NO_FAIL) process.exit(1);
}

function renderSummary(result, findings, docCount, pkgCount, agenticProfile, baselineDelta) {
  const parsedAgentic = resolveAgenticProfile(agenticProfile);
  const gate = result.status === 'FAIL' ? `BREACHED (${result.violations.length} violation(s))` : result.status === 'WARN' ? 'PASSED with warnings' : 'PASSED';
  return [
    '## VulnLens Security Report',
    '',
    `- **Manifests scanned:** ${docCount} (${pkgCount} packages)`,
    `- **Findings:** ${findings.length}${
      baselineDelta
        ? ` new (${baselineDelta.baselinedFindings.length} baselined, ${baselineDelta.resolvedFingerprints.length} resolved)`
        : ''
    }`,
    `- **Policy gate (${escapeMarkdownCell(result.policyName)}):** ${gate}`,
    ...(parsedAgentic && agenticProfile
      ? [`- **OWASP AIVSS v1.0 Profile:** \`${escapeMarkdownCell(agenticProfile.vector)}\``]
      : []),
    '',
    '| Severity | CVSS | EPSS | CVE | Package | Current → Fixed | Source |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...findings.slice(0, 200).map((f) => {
      const aivss = assessRepoFinding(f, parsedAgentic);
      const cvssCell = aivss
        ? `${f.cvssScore.toFixed(1)} (AIVSS ${formatAivssScore(aivss)} [${aivss.effectClass}])`
        : f.cvssScore.toFixed(1);
      return `| **${escapeMarkdownCell(f.severity)}** | ${cvssCell} | ${typeof f.epssScore === 'number' ? `${(f.epssScore * 100).toFixed(1)}%${f.epssSource === 'FIRST_LIVE' ? '' : '~'}` : 'n/a'} | \`${escapeMarkdownCell(f.cveId)}\` | \`${escapeMarkdownCell(f.packageName)}\` | \`${escapeMarkdownCell(f.manifestVersion || f.artifactVersion || '')}\` → \`${escapeMarkdownCell(f.fixedVersion || 'verify')}\` | \`${escapeMarkdownCell(f.manifestSource || f.artifactSource || '')}\` |`;
    }),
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
