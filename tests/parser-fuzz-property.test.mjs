/**
 * Seeded adversarial fuzz & property-based test suite across all registered
 * VulnLens format parsers and the formal ParserPlugin registry contract.
 */
import assert from 'node:assert/strict';
import { performance } from 'node:perf_hooks';
import test from 'node:test';

import { parseSingleDocument } from '@/src/lib/document-service';
import {
  getParserPluginForType,
  listRegisteredParserPlugins,
  registerCustomParserPlugin,
  sanitizeParserPluginOutput,
  unregisterCustomParserPlugin,
} from '@/src/lib/parser-registry';

const ALL_SOURCE_TYPES = [
  ['pom.xml', 'pom.xml'],
  ['build.gradle', 'build.gradle'],
  ['csproj', 'app.csproj'],
  ['package.json', 'package.json'],
  ['package-lock.json', 'package-lock.json'],
  ['pnpm-lock.yaml', 'pnpm-lock.yaml'],
  ['yarn.lock', 'yarn.lock'],
  ['bun.lock', 'bun.lock'],
  ['requirements.txt', 'requirements.txt'],
  ['pyproject.toml', 'pyproject.toml'],
  ['poetry.lock', 'poetry.lock'],
  ['uv.lock', 'uv.lock'],
  ['go.mod', 'go.mod'],
  ['Cargo.toml', 'Cargo.toml'],
  ['Cargo.lock', 'Cargo.lock'],
  ['composer.lock', 'composer.lock'],
  ['Gemfile.lock', 'Gemfile.lock'],
  ['github-actions', '.github/workflows/ci.yml'],
  ['Dockerfile', 'Dockerfile'],
  ['container-yaml', 'docker-compose.yml'],
  ['terraform-hcl', 'main.tf'],
  ['cyclonedx-sbom', 'bom.cdx.json'],
  ['cyclonedx-xml', 'bom.cdx.xml'],
  ['spdx-sbom', 'bom.spdx.json'],
  ['owasp-dc-xml', 'dependency-check-report.xml'],
  ['trivy-json', 'trivy-report.json'],
  ['grype-json', 'grype-report.json'],
  ['sarif', 'results.sarif'],
  ['scanner-json', 'scan.json'],
  ['servicenow-vit', 'vit-export.csv'],
  ['jfrog-xray', 'xray.json'],
  ['prisma-cloud', 'prisma.json'],
  ['cisa-kev', 'known_exploited_vulnerabilities.json'],
];

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function generateFuzzPayload(rng, index) {
  const atoms = [
    '{', '}', '[', ']', '"', "'", ':', ',', '=', '\n', '\r\n', '\0', '\uFEFF',
    '<dependency>', '</dependency>', '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>',
    '__proto__', 'constructor', 'prototype', 'pkg:npm/lodash@4.17.20',
    'FROM alpine:3.19 AS base', 'uses: actions/checkout@main', 'permissions: write-all',
    'pull_request_target', '[[package]]\nname = "serde"\nversion = "1.0.0"\n',
    '=CMD|\' /C calc\'!A0', '+HYPERLINK("javascript:alert(1)")', '@SUM(1+1)',
    'provider "aws" { version = "5.0.0" ', '// comment', '# comment',
  ];

  // Deterministic adversarial archetypes + seeded random mutations
  switch (index % 8) {
    case 0:
      return '';
    case 1:
      return '{'.repeat(250) + '"__proto__":{"polluted":true}' + '}'.repeat(200);
    case 2:
      return `<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">]><project>${'<a b="1">'.repeat(120)}</project>`;
    case 3:
      // Long single-line ReDoS probe (spaces, quotes, equals, brackets without newline)
      return `name = "${'a'.repeat(4000)}${'='.repeat(500)}${' '.repeat(1000)}`;
    case 4:
      return `{"packages":{"":{"dependencies":{"__proto__":"1.0.0","lodash":"4.17.20"}},${'"x":1,'.repeat(150)}"y":2}}`;
    case 5:
      return `cve,package,version,severity\n"=1+1","__proto__","1.0.0","CRITICAL"\n${'"unclosed,'.repeat(80)}`;
    default: {
      const len = 4 + Math.floor(rng() * 45);
      let out = '';
      for (let i = 0; i < len; i++) {
        out += atoms[Math.floor(rng() * atoms.length)];
      }
      return out;
    }
  }
}

function assertOutputInvariants(bundle, label) {
  assert.ok(bundle.doc.id.startsWith('doc'), `${label}: doc.id prefix`);
  assert.ok(bundle.doc.filename.length <= 200, `${label}: filename cap`);
  assert.ok(Array.isArray(bundle.packages), `${label}: packages array`);
  assert.ok(Array.isArray(bundle.vits), `${label}: vits array`);
  assert.ok(Array.isArray(bundle.artifacts), `${label}: artifacts array`);
  for (const pkg of bundle.packages) {
    assert.equal(typeof pkg.name, 'string', `${label}: pkg.name string`);
    assert.ok(pkg.name.length > 0, `${label}: pkg.name non-empty`);
    assert.equal(typeof pkg.version, 'string', `${label}: pkg.version string`);
    assert.ok(pkg.scope === 'runtime' || pkg.scope === 'dev', `${label}: pkg.scope`);
  }
}

test('1,650 seeded adversarial fuzz & ReDoS property checks across all 33 format parsers', () => {
  const rng = mulberry32(0x56554c4e); // 'VULN' deterministic seed
  let totalRuns = 0;

  for (let round = 0; round < 50; round++) {
    const payload = generateFuzzPayload(rng, round);
    for (const [explicitType, filename] of ALL_SOURCE_TYPES) {
      const t0 = performance.now();
      const res = parseSingleDocument(filename, payload, explicitType);
      const elapsedMs = performance.now() - t0;
      totalRuns++;

      // Property 1: No ReDoS / catastrophic backtracking (< 250ms per adversarial input)
      assert.ok(
        elapsedMs < 250,
        `Parser ${explicitType} took ${elapsedMs.toFixed(1)}ms on fuzz round ${round}`
      );

      // Property 2: Never mutates Object.prototype (__proto__ pollution guard)
      assert.equal(
        Object.prototype.polluted,
        undefined,
        `Prototype polluted on ${explicitType} round ${round}`
      );

      // Property 3: Discriminated result satisfies structural invariants when ok === true
      if (res.ok) {
        assertOutputInvariants(res.value, `${explicitType}#${round}`);
      } else {
        assert.equal(typeof res.error, 'string');
        assert.ok(res.error.length > 0);
      }
    }
  }

  assert.equal(totalRuns, 50 * ALL_SOURCE_TYPES.length);
});

test('15 MB local parsing ceiling rejects oversized files before running regexes', () => {
  const oversized = 'a'.repeat(15 * 1024 * 1024 + 64);
  const res = parseSingleDocument('package-lock.json', oversized);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.match(res.error, /15 MB/);
  }
});

test('ParserPlugin registry supports custom plugins, fault isolation, and output sanitization', () => {
  assert.ok(listRegisteredParserPlugins().length >= 30);
  assert.ok(getParserPluginForType('package-lock.json'));

  assert.throws(() => registerCustomParserPlugin({ id: '', fileType: 'package.json', displayName: 'x', parse: () => ({ summary: '' }) }));
  assert.throws(() => registerCustomParserPlugin({ id: 'builtin:bad', fileType: 'package.json', displayName: 'x', parse: () => ({ summary: '' }) }));
  assert.throws(() => registerCustomParserPlugin({ id: 'no-fn', fileType: 'package.json', displayName: 'x' }));

  // Faulty custom matcher never crashes standard ingestion
  registerCustomParserPlugin({
    id: 'org:throwing-matcher',
    fileType: 'package.json',
    displayName: 'Throwing Matcher',
    matches: () => {
      throw new Error('matcher boom');
    },
    parse: () => ({ summary: 'unreachable' }),
  });

  // Custom enterprise manifest plugin with sanitized outputs
  registerCustomParserPlugin({
    id: 'org:internal-lock',
    fileType: 'package.json',
    displayName: 'Internal Lock Format',
    matches: (filename) => filename.endsWith('.orglock'),
    parse: (_content, filename) => ({
      packages: [
        {
          id: '',
          ecosystem: 'npm',
          name: '  lodash  ',
          version: '4.17.20',
          scope: 'invalid-scope',
          sourceFile: filename,
          sourceType: 'package.json',
        },
        {
          id: 'bad-eco',
          ecosystem: 'UnknownEco',
          name: 'ignored',
          version: '1.0.0',
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'package.json',
        },
      ],
      summary: 'Custom internal lockfile parsed',
    }),
  });

  try {
    const res = parseSingleDocument('service.orglock', 'lodash=4.17.20');
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.packages.length, 1);
      assert.equal(res.value.packages[0].name, 'lodash');
      assert.equal(res.value.packages[0].scope, 'runtime');
    }

    // Standard files continue routing to built-in parsers unaffected
    const std = parseSingleDocument('package.json', '{"dependencies":{"express":"4.19.2"}}');
    assert.equal(std.ok, true);
    if (std.ok) {
      assert.equal(std.value.packages[0].name, 'express');
    }
  } finally {
    assert.equal(unregisterCustomParserPlugin('org:throwing-matcher'), true);
    assert.equal(unregisterCustomParserPlugin('org:internal-lock'), true);
  }

  const sanitized = sanitizeParserPluginOutput({ packages: [], summary: 'ok' });
  assert.equal(sanitized.summary, 'ok');
});
