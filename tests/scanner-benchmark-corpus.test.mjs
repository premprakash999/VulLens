/**
 * Multi-Scanner Precision & Recall Regression Benchmark Corpus.
 *
 * Benchmarks VulnLens end-to-end offline correlation against ground-truth
 * reference detections from osv-scanner, npm audit, trivy, and grype across
 * vulnerable vs. patched manifests and cross-scanner deduplication scenarios.
 */
import assert from 'node:assert/strict';
import test from 'node:test';

import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { parseSingleDocument } from '@/src/lib/document-service';
import { matchBundledAdvisories, packageKey } from '@/src/lib/osv-client';

function runOfflinePipeline(files) {
  const packages = [];
  const vits = [];
  const artifacts = [];

  for (const { filename, content } of files) {
    const parsed = parseSingleDocument(filename, content);
    assert.equal(parsed.ok, true, `Expected ${filename} to parse cleanly`);
    if (parsed.ok) {
      packages.push(...parsed.value.packages);
      vits.push(...parsed.value.vits);
      artifacts.push(...parsed.value.artifacts);
    }
  }

  const advisoriesByPackageKey = new Map();
  for (const pkg of packages) {
    if (pkg.ecosystem === 'Docker') continue;
    const key = packageKey(pkg.ecosystem, pkg.name, pkg.version);
    if (!advisoriesByPackageKey.has(key)) {
      const matched = matchBundledAdvisories(pkg);
      if (matched.length > 0) advisoriesByPackageKey.set(key, matched);
    }
  }

  return correlateWorkspaceFindings({
    packages,
    advisoriesByPackageKey,
    vitRecords: vits,
    artifactRecords: artifacts,
  });
}

const BENCHMARK_CASES = [
  {
    name: 'Maven pom.xml (osv-scanner parity: Log4Shell, SnakeYAML, Text4Shell)',
    vulnerableFiles: [
      {
        filename: 'pom.xml',
        content: `<project>
          <properties><log4j.version>2.14.1</log4j.version></properties>
          <dependencies>
            <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>\${log4j.version}</version></dependency>
            <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>1.33</version></dependency>
            <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
          </dependencies>
        </project>`,
      },
    ],
    patchedFiles: [
      {
        filename: 'pom.xml',
        content: `<project>
          <dependencies>
            <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.17.1</version></dependency>
            <dependency><groupId>org.yaml</groupId><artifactId>snakeyaml</artifactId><version>2.0</version></dependency>
            <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency>
          </dependencies>
        </project>`,
      },
    ],
    expectedCves: ['CVE-2021-44228', 'CVE-2022-1471', 'CVE-2022-42889'],
  },
  {
    name: 'npm package-lock.json v3 (npm audit parity: lodash, minimist, express, jsonwebtoken)',
    vulnerableFiles: [
      {
        filename: 'package-lock.json',
        content: JSON.stringify({
          name: 'bench-npm',
          lockfileVersion: 3,
          packages: {
            '': { name: 'bench-npm', version: '1.0.0' },
            'node_modules/lodash': { version: '4.17.20' },
            'node_modules/minimist': { version: '1.2.5' },
            'node_modules/express': { version: '4.18.2' },
            'node_modules/jsonwebtoken': { version: '8.5.1' },
          },
        }),
      },
    ],
    patchedFiles: [
      {
        filename: 'package-lock.json',
        content: JSON.stringify({
          name: 'bench-npm',
          lockfileVersion: 3,
          packages: {
            '': { name: 'bench-npm', version: '1.0.0' },
            'node_modules/lodash': { version: '4.17.21' },
            'node_modules/minimist': { version: '1.2.8' },
            'node_modules/express': { version: '4.21.2' },
            'node_modules/jsonwebtoken': { version: '9.0.2' },
          },
        }),
      },
    ],
    expectedCves: ['CVE-2021-23337', 'CVE-2021-44906', 'CVE-2024-29041', 'CVE-2022-23529'],
  },
  {
    name: 'Python requirements.txt (osv-scanner / pip-audit parity: urllib3, jinja2, cryptography)',
    vulnerableFiles: [
      {
        filename: 'requirements.txt',
        content: 'urllib3==2.2.1\njinja2==3.1.3\ncryptography==42.0.3\n',
      },
    ],
    patchedFiles: [
      {
        filename: 'requirements.txt',
        content: 'urllib3==2.2.3\njinja2==3.1.5\ncryptography==43.0.1\n',
      },
    ],
    expectedCves: ['CVE-2024-37891', 'CVE-2024-34064', 'CVE-2024-26130'],
  },
  {
    name: 'GitHub Actions workflow supply-chain checks (unpinned branch, write-all, pull_request_target)',
    vulnerableFiles: [
      {
        filename: '.github/workflows/unsafe.yml',
        content: `name: Unsafe
on: pull_request_target
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@main
`,
      },
    ],
    patchedFiles: [
      {
        filename: '.github/workflows/safe.yml',
        content: `name: Safe
on: pull_request
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
`,
      },
    ],
    expectedCves: ['GHA-UNPINNED-BRANCH', 'GHA-EXCESSIVE-PERMISSIONS', 'GHA-PR-TARGET-INJECTION'],
  },
];

for (const bench of BENCHMARK_CASES) {
  test(`benchmark precision/recall: ${bench.name}`, () => {
    const vulnFindings = runOfflinePipeline(bench.vulnerableFiles);
    const detectedCves = new Set(vulnFindings.map((f) => f.cveId));

    // 100% recall on ground-truth expected CVEs
    for (const expectedCve of bench.expectedCves) {
      assert.ok(
        detectedCves.has(expectedCve),
        `Missing expected finding ${expectedCve} in ${bench.name} (got: ${[...detectedCves].join(', ')})`
      );
    }

    // 100% precision / 0 false positives on patched versions
    const patchedFindings = runOfflinePipeline(bench.patchedFiles);
    const falsePositives = patchedFindings.filter((f) => bench.expectedCves.includes(f.cveId));
    assert.deepEqual(
      falsePositives.map((f) => `${f.cveId}@${f.packageName}:${f.currentVersion}`),
      [],
      `Expected zero false positives on patched manifest in ${bench.name}`
    );
  });
}

test('cross-scanner deduplication: overlapping lockfile + CycloneDX + Trivy + Grype produces 1 unified finding', () => {
  const overlappingFiles = [
    {
      filename: 'package-lock.json',
      content: JSON.stringify({
        name: 'dedup-app',
        lockfileVersion: 3,
        packages: {
          '': { name: 'dedup-app', version: '1.0.0' },
          'node_modules/lodash': { version: '4.17.20' },
        },
      }),
    },
    {
      filename: 'bom.cdx.json',
      content: JSON.stringify({
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        components: [{ name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' }],
      }),
    },
    {
      filename: 'trivy.json',
      content: JSON.stringify({
        Results: [
          {
            Target: 'package-lock.json',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2021-23337',
                PkgName: 'lodash',
                InstalledVersion: '4.17.20',
                FixedVersion: '4.17.21',
                Severity: 'HIGH',
              },
            ],
          },
        ],
      }),
    },
    {
      filename: 'grype.json',
      content: JSON.stringify({
        matches: [
          {
            vulnerability: {
              id: 'CVE-2021-23337',
              severity: 'High',
              fix: { versions: ['4.17.21'] },
            },
            artifact: { name: 'lodash', version: '4.17.20', type: 'npm' },
          },
        ],
      }),
    },
  ];

  const findings = runOfflinePipeline(overlappingFiles);
  const lodashCveRows = findings.filter(
    (f) => f.cveId === 'CVE-2021-23337' && f.packageName.toLowerCase() === 'lodash'
  );
  assert.equal(
    lodashCveRows.length,
    1,
    `Expected overlapping lockfile + SBOM + Trivy + Grype reports to correlate into 1 row, got ${lodashCveRows.length}`
  );
  assert.equal(lodashCveRows[0].fixedVersion, '4.17.21');
});
