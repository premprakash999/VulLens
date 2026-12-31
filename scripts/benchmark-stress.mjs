#!/usr/bin/env node
/**
 * VulnLens Enterprise Stress & Load Benchmark Suite.
 *
 * Synthesizes large-scale monorepo lockfiles (10,000+ npm packages, 5,000 Rust crates,
 * 5,000 Python uv packages) and runs the full correlation, PQC-readiness, policy gate,
 * baseline delta, CycloneDX 1.6 SBOM/CBOM, and OpenVEX pipelines with hard latency SLOs.
 *
 * Usage:
 *   npm run test:stress
 *   node --import ./scripts/ts-alias-loader.mjs scripts/benchmark-stress.mjs --json
 */
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';

import { buildBaselineDocument, partitionFindingsByBaseline } from '@/src/lib/baseline';
import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { buildCycloneDxSbomVexPayload } from '@/src/lib/exporters';
import { packageKey } from '@/src/lib/osv-client';
import { parseCargoLock, parsePackageLockJson, parseUvLock } from '@/src/lib/parsers';
import { DEFAULT_POLICY, evaluatePolicy } from '@/src/lib/policy-engine';
import { buildOpenVexDocument } from '@/src/lib/vex-governance';

const JSON_MODE = process.argv.includes('--json');

function buildSyntheticPackageLock(count) {
  const packages = {
    '': {
      name: 'enterprise-monorepo',
      version: '1.0.0',
      dependencies: {
        'root-pkg-0': '1.0.0',
        'root-pkg-1': '1.0.0',
        '@noble/bls12-381': '3.1.0',
        '@noble/ed25519': '2.2.3',
      },
    },
    'node_modules/root-pkg-0': {
      version: '1.0.0',
      dependencies: { 'trans-pkg-0': '1.0.0' },
    },
    'node_modules/root-pkg-1': {
      version: '1.0.0',
      dependencies: { 'trans-pkg-1': '1.0.0' },
    },
    'node_modules/@noble/bls12-381': { version: '3.1.0' },
    'node_modules/@noble/ed25519': { version: '2.2.3' },
  };

  for (let i = 0; i < count - 4; i++) {
    const name = `trans-pkg-${i}`;
    packages[`node_modules/${name}`] = {
      version: `${(i % 9) + 1}.${i % 20}.${i % 10}`,
      ...(i < count - 6 ? { dependencies: { [`trans-pkg-${i + 2}`]: '1.0.0' } } : {}),
    };
  }

  return JSON.stringify({
    name: 'enterprise-monorepo',
    version: '1.0.0',
    lockfileVersion: 3,
    packages,
  });
}

function buildSyntheticCargoLock(count) {
  const lines = ['version = 3', ''];
  for (let i = 0; i < count; i++) {
    const name = i === 0 ? 'ed25519-dalek' : `crate-mod-${i}`;
    lines.push('[[package]]');
    lines.push(`name = "${name}"`);
    lines.push(`version = "${(i % 5) + 1}.${i % 15}.${i % 9}"`);
    lines.push('source = "registry+https://github.com/rust-lang/crates.io-index"');
    if (i < count - 1) {
      lines.push(`dependencies = ["crate-mod-${i + 1}"]`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildSyntheticUvLock(count) {
  const lines = ['version = 1', 'requires-python = ">=3.12"', ''];
  for (let i = 0; i < count; i++) {
    const name = i === 0 ? 'py-ecc' : `py-service-${i}`;
    lines.push('[[package]]');
    lines.push(`name = "${name}"`);
    lines.push(`version = "${(i % 4) + 1}.${i % 12}.${i % 8}"`);
    if (i < count - 1) {
      lines.push(`dependencies = [{ name = "py-service-${i + 1}" }]`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function buildSyntheticAdvisories(packages, advisoryCount) {
  const map = new Map();
  const step = Math.max(1, Math.floor(packages.length / advisoryCount));
  let created = 0;

  for (let i = 0; i < packages.length && created < advisoryCount; i += step) {
    const pkg = packages[i];
    const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
    const id = `GHSA-stress-${String(created).padStart(4, '0')}`;
    const cve = `CVE-2026-${String(10000 + created)}`;
    const adv = {
      id,
      aliases: [cve],
      summary: `Synthetic stress advisory for ${pkg.name}@${pkg.version}`,
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
      affected: [
        {
          package: { ecosystem: pkg.ecosystem, name: pkg.name },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '99.0.0' }] }],
        },
      ],
    };
    const existing = map.get(key) || [];
    existing.push(adv);
    map.set(key, existing);
    created++;
  }
  return map;
}

function measure(name, sloMs, fn) {
  const start = performance.now();
  const result = fn();
  const elapsedMs = Number((performance.now() - start).toFixed(1));
  const passed = elapsedMs <= sloMs;
  return { name, elapsedMs, sloMs, passed, result };
}

function main() {
  const heapStartMb = process.memoryUsage().heapUsed / (1024 * 1024);
  const results = [];

  // 1. Parse 10,000-package npm package-lock.json v3
  const npmRaw = buildSyntheticPackageLock(10_000);
  const npmBench = measure('Parse 10,000-pkg package-lock.json v3', 2500, () =>
    parsePackageLockJson(npmRaw, 'package-lock.json')
  );
  assert.equal(npmBench.result.length, 10_000, 'Expected 10,000 parsed npm packages');
  results.push(npmBench);

  // 2. Parse 5,000-crate Cargo.lock
  const cargoRaw = buildSyntheticCargoLock(5_000);
  const cargoBench = measure('Parse 5,000-crate Cargo.lock', 1500, () =>
    parseCargoLock(cargoRaw, 'Cargo.lock')
  );
  assert.equal(cargoBench.result.length, 5_000, 'Expected 5,000 parsed Cargo crates');
  results.push(cargoBench);

  // 3. Parse 5,000-package uv.lock
  const uvRaw = buildSyntheticUvLock(5_000);
  const uvBench = measure('Parse 5,000-pkg uv.lock', 1500, () => parseUvLock(uvRaw, 'uv.lock'));
  assert.equal(uvBench.result.length, 5_000, 'Expected 5,000 parsed uv packages');
  results.push(uvBench);

  // 4. Correlate 20,000 total packages + 500 OSV advisories + PQC audit
  const allPackages = [...npmBench.result, ...cargoBench.result, ...uvBench.result];
  const advisoriesByPackageKey = buildSyntheticAdvisories(allPackages, 500);
  const corrBench = measure('Correlate 20,000 pkgs + 500 advisories + PQC', 3500, () =>
    correlateWorkspaceFindings({
      packages: allPackages,
      advisoriesByPackageKey,
      vitRecords: [],
      artifactRecords: [],
    })
  );
  assert.ok(
    corrBench.result.length >= 504,
    `Expected >= 504 findings (500 OSV + 4 PQC), got ${corrBench.result.length}`
  );
  results.push(corrBench);

  // 5. Policy Gate + PR Delta Baseline + OpenVEX + CycloneDX 1.6 CBOM export
  const findings = corrBench.result;
  const exportBench = measure('Policy Gate + Baseline + OpenVEX + CycloneDX 1.6 (20k pkgs)', 2500, () => {
    const policyEval = evaluatePolicy(findings, {}, {
      ...DEFAULT_POLICY,
      blockOnImmediatePqcCrypto: true,
    });
    assert.equal(policyEval.status, 'FAIL');

    const baseline = buildBaselineDocument(findings.slice(0, 400));
    const delta = partitionFindingsByBaseline(findings, baseline);
    assert.equal(delta.baselinedFindings.length, 400);
    assert.equal(delta.newFindings.length, findings.length - 400);

    const triageNotes = {};
    for (const f of findings.slice(0, 100)) {
      triageNotes[f.id] = {
        findingId: f.id,
        status: 'FALSE_POSITIVE',
        vexJustification: 'vulnerable_code_not_in_execute_path',
        note: 'Synthetic stress triage note',
        updatedAt: new Date().toISOString(),
      };
    }
    const vex = buildOpenVexDocument(findings.slice(0, 100), triageNotes);
    assert.equal(vex.statements.length, 100);

    const cdx = buildCycloneDxSbomVexPayload(allPackages, findings, {});
    assert.equal(cdx.components.length, 20_000);
    return { policyStatus: policyEval.status, components: cdx.components.length };
  });
  results.push(exportBench);

  const heapEndMb = process.memoryUsage().heapUsed / (1024 * 1024);
  const heapDeltaMb = Number((heapEndMb - heapStartMb).toFixed(1));
  const allPassed = results.every((r) => r.passed);

  if (JSON_MODE) {
    console.log(
      JSON.stringify(
        {
          passed: allPassed,
          totalPackages: allPackages.length,
          totalFindings: findings.length,
          heapDeltaMb,
          benchmarks: results.map(({ name, elapsedMs, sloMs, passed }) => ({
            name,
            elapsedMs,
            sloMs,
            passed,
          })),
        },
        null,
        2
      )
    );
  } else {
    console.log('VulnLens Stress & Load Benchmark');
    console.log('================================');
    for (const r of results) {
      const status = r.passed ? 'PASS' : 'FAIL';
      console.log(
        `${status}  ${r.name.padEnd(60)} ${String(r.elapsedMs).padStart(7)} ms / ${r.sloMs} ms SLO`
      );
    }
    console.log(
      `\nScale: ${allPackages.length.toLocaleString()} packages · ${findings.length.toLocaleString()} findings · Heap delta: ${heapDeltaMb} MB`
    );
  }

  if (!allPassed) {
    process.exitCode = 1;
  }
}

main();
