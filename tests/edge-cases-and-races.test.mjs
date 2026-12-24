import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';

import { correlateWorkspaceFindings } from '@/src/lib/correlation-engine';
import { parseSingleDocument } from '@/src/lib/document-service';
import { clearGitHubScanCache, scanPublicGitHubRepo } from '@/src/lib/github-scanner';
import {
  AirGapBlockedError,
  clearNetworkAuditLog,
  getNetworkAuditLog,
  guardedFetch,
  setNetworkModeGuard,
} from '@/src/lib/network-guard';
import { queryVulnerabilitiesForPackages } from '@/src/lib/osv-client';
import {
  parseContainerYaml,
  parseTerraformHcl,
  parseUniversalScannerJson,
} from '@/src/lib/parsers';
import {
  MAX_LOCAL_FILE_BYTES,
  sanitizeExternalUrl,
  sanitizeImportedWorkspace,
  sanitizeTriageNotesMap,
} from '@/src/lib/sanitize';

const originalGlobalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalGlobalFetch;
  setNetworkModeGuard('AIR_GAPPED');
  clearNetworkAuditLog();
  clearGitHubScanCache();
});

describe('Edge Cases — XML Security, Multi-Record Boundaries & Malformed Inputs', () => {
  it('blocks XXE DOCTYPE / ENTITY payloads across all XML parsers (csproj, CycloneDX XML, OWASP DC)', () => {
    const xxePayloads = [
      {
        name: 'App.csproj',
        content: `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>`,
      },
      {
        name: 'bom.cdx.xml',
        content: `<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY xxe SYSTEM "http://evil.invalid">]><bom xmlns="http://cyclonedx.org/schema/bom/1.5"><components></components></bom>`,
      },
      {
        name: 'dependency-check-report.xml',
        content: `<?xml version="1.0"?><!DOCTYPE analysis [<!ENTITY lol "lol">]><analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.2.5.xsd"><dependencies></dependencies></analysis>`,
      },
    ];

    for (const tc of xxePayloads) {
      const res = parseSingleDocument(tc.name, tc.content);
      assert.equal(res.ok, false, `Expected XXE payload in ${tc.name} to be rejected`);
      if (!res.ok) {
        assert.match(res.error, /DOCTYPE|ENTITY/i);
      }
    }
  });

  it('parses multi-component CycloneDX XML and multi-dependency OWASP DC XML without tag-boundary bleed', () => {
    const multiCdx = `<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5">
  <components>
    <component type="library" bom-ref="ref-1">
      <name>lodash</name>
      <version>4.17.20</version>
      <purl>pkg:npm/lodash@4.17.20</purl>
    </component>
    <component type="library" bom-ref="ref-2">
      <group>org.yaml</group>
      <name>snakeyaml</name>
      <version>1.33</version>
      <purl>pkg:maven/org.yaml/snakeyaml@1.33</purl>
    </component>
  </components>
  <vulnerabilities>
    <vulnerability>
      <id>CVE-2021-23337</id>
      <ratings><rating><severity>high</severity></rating></ratings>
      <affects><target><ref>ref-1</ref></target></affects>
    </vulnerability>
    <vulnerability>
      <id>CVE-2022-1471</id>
      <ratings><rating><severity>critical</severity></rating></ratings>
      <affects><target><ref>ref-2</ref></target></affects>
    </vulnerability>
  </vulnerabilities>
</bom>`;

    const cdxRes = parseSingleDocument('multi-bom.xml', multiCdx);
    assert.equal(cdxRes.ok, true);
    if (cdxRes.ok) {
      assert.equal(cdxRes.value.packages.length, 2);
      assert.equal(cdxRes.value.artifacts.length, 2);
      assert.equal(cdxRes.value.artifacts[0].packageName, 'lodash');
      assert.equal(cdxRes.value.artifacts[1].packageName, 'org.yaml:snakeyaml');
      assert.equal(cdxRes.value.artifacts[1].ecosystem, 'Maven');
    }

    const multiOdc = `<?xml version="1.0"?>
<analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.2.5.xsd">
  <dependencies>
    <dependency>
      <fileName>snakeyaml-1.33.jar</fileName>
      <identifiers><package><id>pkg:maven/org.yaml/snakeyaml@1.33</id></package></identifiers>
      <vulnerabilities>
        <vulnerability><name>CVE-2022-1471</name><severity>CRITICAL</severity></vulnerability>
        <vulnerability><name>CVE-2022-25857</name><severity>HIGH</severity></vulnerability>
      </vulnerabilities>
    </dependency>
    <dependency>
      <fileName>commons-text-1.9.jar</fileName>
      <identifiers><package><id>pkg:maven/org.apache.commons/commons-text@1.9</id></package></identifiers>
      <vulnerabilities>
        <vulnerability><name>CVE-2022-42889</name><severity>CRITICAL</severity></vulnerability>
      </vulnerabilities>
    </dependency>
  </dependencies>
</analysis>`;

    const odcRes = parseSingleDocument('dependency-check-report.xml', multiOdc);
    assert.equal(odcRes.ok, true);
    if (odcRes.ok) {
      assert.equal(odcRes.value.packages.length, 2);
      assert.equal(odcRes.value.artifacts.length, 3);
      assert.equal(odcRes.value.artifacts[2].packageName, 'org.apache.commons:commons-text');
    }
  });

  it('parses child <Version> elements in .csproj and Update attributes in Directory.Packages.props', () => {
    const propsXml = `<Project>
  <ItemGroup>
    <PackageReference Include="Serilog">
      <Version>3.1.1</Version>
    </PackageReference>
    <PackageVersion Update="Azure.Identity" Version="1.10.4" />
  </ItemGroup>
</Project>`;
    const res = parseSingleDocument('Directory.Packages.props', propsXml);
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value.doc.fileType, 'csproj');
      assert.equal(res.value.packages.length, 2);
      assert.deepEqual(
        res.value.packages.map((p) => `${p.name}@${p.version}`),
        ['Serilog@3.1.1', 'Azure.Identity@1.10.4']
      );
    }
  });

  it('handles container YAML digests, registry ports, comments, and skips template variables', () => {
    const yaml = `
services:
  proxy:
    image: registry.internal:5000/edge/nginx:1.25.3@sha256:abcdef123456 # pinned
  dynamic:
    image: \${{ env.APP_IMAGE }}
  shellvar:
    image: $RUNTIME_IMAGE
  bare:
    image: 'redis'
`;
    const pkgs = parseContainerYaml(yaml, 'compose.yaml');
    assert.equal(pkgs.length, 2);
    assert.equal(pkgs[0].name, 'registry.internal:5000/edge/nginx');
    assert.equal(pkgs[0].version, '1.25.3');
    assert.equal(pkgs[1].name, 'redis');
    assert.equal(pkgs[1].version, 'latest');
  });

  it('handles Terraform HCL inline objects, comments, version constraints, and ignores local modules', () => {
    const hcl = `
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.31.0, < 6.0" }
    # comment line
    google = {
      source  = "registry.terraform.io/hashicorp/google"
      version = ">= 5.10.0" # inline comment
    }
  }
}
module "local_vpc" {
  source = "../modules/vpc"
}
`;
    const pkgs = parseTerraformHcl(hcl, 'providers.tf');
    assert.equal(pkgs.length, 2);
    assert.equal(pkgs[0].name, 'hashicorp/aws');
    assert.equal(pkgs[0].version, '5.31.0');
    assert.equal(pkgs[1].name, 'hashicorp/google');
    assert.equal(pkgs[1].version, '5.10.0');
  });

  it('handles npm audit v1 advisories, generic scanner alerts/findings, and strips prototype keys', () => {
    const npmAuditV1 = JSON.stringify({
      advisories: {
        '1094567': {
          module_name: 'axios',
          severity: 'high',
          cves: ['CVE-2023-45857'],
          patched_versions: '>=1.6.0',
        },
      },
    });
    const v1Res = parseUniversalScannerJson(npmAuditV1, 'audit-v1.json');
    assert.equal(v1Res.artifacts.length, 1);
    assert.equal(v1Res.artifacts[0].scanner, 'npm audit');
    assert.equal(v1Res.artifacts[0].cveId, 'CVE-2023-45857');

    const genericFindings = `{"__proto__":{"polluted":true},"findings":[{"purl":"pkg:pypi/urllib3@1.26.5","cveId":"CVE-2023-43804","severity":"medium","fixedVersion":"1.26.17"}]}`;
    const genRes = parseUniversalScannerJson(genericFindings, 'custom-scan.json');
    assert.equal(({}).polluted, undefined);
    assert.equal(genRes.artifacts.length, 1);
    assert.equal(genRes.artifacts[0].ecosystem, 'PyPI');
    assert.equal(genRes.artifacts[0].packageName, 'urllib3');
    assert.equal(genRes.packages.length, 1);
  });

  it('enforces the 15 MB local file limit and gracefully reports malformed JSON without throwing', () => {
    const oversized = 'a'.repeat(MAX_LOCAL_FILE_BYTES + 1024);
    const overRes = parseSingleDocument('huge.json', oversized);
    assert.equal(overRes.ok, false);
    if (!overRes.ok) {
      assert.match(overRes.error, /15 MB/);
    }

    const badJson = parseSingleDocument('package.json', '{ invalid json');
    assert.equal(badJson.ok, false);

    const crlfCsv =
      'Ticket,CVE_ID,Pkg_Name,Installed_Version,Severity,Team\r\n"JIRA-1,2",CVE-2024-0001,"lodash",4.17.20,Critical,"Core, Infra"\r\n';
    const csvRes = parseSingleDocument('export.csv', crlfCsv);
    assert.equal(csvRes.ok, true);
    if (csvRes.ok) {
      assert.equal(csvRes.value.vits.length, 1);
      assert.equal(csvRes.value.vits[0].vitNumber, 'JIRA-1,2');
      assert.equal(csvRes.value.vits[0].assignmentGroup, 'Core, Infra');
    }
  });

  it('sanitizes untrusted external URLs, triage maps, and imported workspace payloads', () => {
    assert.equal(sanitizeExternalUrl('javascript:alert(1)'), null);
    assert.equal(sanitizeExternalUrl('data:text/html,<script>alert(1)</script>'), null);
    assert.equal(sanitizeExternalUrl('file:///etc/passwd'), null);
    assert.equal(sanitizeExternalUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-1234'), 'https://nvd.nist.gov/vuln/detail/CVE-2024-1234');

    const safeNotes = sanitizeTriageNotesMap({
      __proto__: { findingId: 'x', status: 'OPEN', note: 'evil', updatedAt: '' },
      'finding-1': { findingId: 'finding-1', status: 'INVALID_ENUM', note: 'triaged', updatedAt: '2026-01-01' },
    });
    assert.equal(Object.prototype.hasOwnProperty.call(safeNotes, '__proto__'), false);
    assert.equal(safeNotes['finding-1'].status, 'OPEN');

    const imported = sanitizeImportedWorkspace(
      JSON.stringify({
        networkMode: 'AIR_GAPPED',
        userRole: 'invalid-role',
        alertCvssThreshold: 99,
        documents: [],
        findings: [
          {
            id: 'f1',
            references: [
              { type: 'ADVISORY', url: 'javascript:alert(1)' },
              { type: 'ADVISORY', url: 'https://osv.dev/vulnerability/GHSA-1234' },
            ],
          },
        ],
      })
    );
    assert.equal(imported.networkMode, 'AIR_GAPPED');
    assert.equal(imported.userRole, undefined);
    assert.equal(imported.alertCvssThreshold, undefined);
    assert.equal(imported.findings?.[0].references.length, 1);
  });
});

describe('Correlation Engine — Deduplication, Build Drift & IaC/NuGet Diffs', () => {
  it('merges duplicate CVE records across manifest, scanner, and tracker into a single finding and builds NuGet/Terraform diffs', () => {
    const csproj = parseSingleDocument(
      'App.csproj',
      `<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>`
    );
    const tf = parseSingleDocument(
      'versions.tf',
      `terraform {\n  required_providers {\n    aws = {\n      source  = "hashicorp/aws"\n      version = "5.10.0"\n    }\n  }\n}\n`
    );
    const compose = parseSingleDocument(
      'docker-compose.yml',
      `services:\n  cache:\n    image: redis:latest\n`
    );
    const driftedPkg = parseSingleDocument(
      'package.json',
      JSON.stringify({ dependencies: { axios: '1.6.0' } })
    );
    assert.equal(csproj.ok, true);
    assert.equal(tf.ok, true);
    assert.equal(compose.ok, true);
    assert.equal(driftedPkg.ok, true);
    if (!csproj.ok || !tf.ok || !compose.ok || !driftedPkg.ok) return;

    const findings = correlateWorkspaceFindings({
      packages: [
        ...csproj.value.packages,
        ...tf.value.packages,
        ...compose.value.packages,
        ...driftedPkg.value.packages,
      ],
      advisoriesByPackageKey: new Map(),
      vitRecords: [
        {
          id: 'vit-1',
          vitNumber: 'SEC-901',
          cveId: 'CVE-2024-21907',
          configurationItem: 'billing-api',
          riskRating: 'HIGH',
          assignmentGroup: 'Platform',
          state: 'Open',
          packageName: 'Newtonsoft.Json',
          ecosystem: 'NuGet',
          detectedVersion: '13.0.1',
          fixedVersion: '13.0.3',
          sourceFile: 'jira.csv',
        },
      ],
      artifactRecords: [
        {
          id: 'art-1',
          scanner: 'Trivy',
          artifactName: 'billing-api:latest',
          packageName: 'Newtonsoft.Json',
          ecosystem: 'NuGet',
          detectedVersion: '13.0.1',
          cveId: 'CVE-2024-21907',
          fixedVersion: '13.0.3',
          severity: 'HIGH',
          sourceFile: 'trivy.json',
        },
        {
          id: 'art-2',
          scanner: 'Trivy',
          artifactName: 'infra-tf',
          packageName: 'hashicorp/aws',
          ecosystem: 'Cloud / IaC',
          detectedVersion: '5.10.0',
          cveId: 'CVE-2024-99900',
          fixedVersion: '5.31.0',
          severity: 'MEDIUM',
          sourceFile: 'trivy-tf.json',
        },
        {
          id: 'art-3',
          scanner: 'Trivy',
          artifactName: 'web-image:old',
          packageName: 'axios',
          ecosystem: 'npm',
          detectedVersion: '1.5.0',
          cveId: 'CVE-2023-45857',
          fixedVersion: '1.6.0',
          severity: 'HIGH',
          sourceFile: 'trivy-web.json',
        },
      ],
    });

    const nugetMatches = findings.filter((f) => f.cveId === 'CVE-2024-21907');
    assert.equal(nugetMatches.length, 1, 'Same CVE across tracker + Trivy should merge into 1 finding');
    assert.equal(nugetMatches[0].lifecycleState, 'ACTIVE_VIT');
    assert.equal(nugetMatches[0].manifestDiff?.filename, 'App.csproj');
    assert.ok(nugetMatches[0].manifestDiff?.after.includes('13.0.3'));

    // Scores derived from a tracker or scanner rating are marked as estimates.
    assert.equal(nugetMatches[0].cvssSource, 'ESTIMATED');

    const tfMatch = findings.find((f) => f.cveId === 'CVE-2024-99900');
    assert.ok(tfMatch, 'Expected Terraform finding');
    assert.equal(tfMatch.cvssSource, 'ESTIMATED');
    for (const f of findings) assert.ok(f.cvssSource, `${f.cveId} has no CVSS source`);
    assert.equal(tfMatch.manifestDiff?.filename, 'versions.tf');
    assert.ok(tfMatch.manifestDiff?.after.includes('>= 5.31.0'));

    const driftMatch = findings.find((f) => f.cveId === 'CVE-2023-45857');
    assert.ok(driftMatch, 'Expected BUILD_DRIFT finding when Git has 1.6.0 but artifact has 1.5.0');
    assert.equal(driftMatch.lifecycleState, 'BUILD_DRIFT');

    const baseImageMatch = findings.find((f) => f.lifecycleState === 'BASE_IMAGE_RISK');
    assert.ok(baseImageMatch, 'Expected BASE_IMAGE_RISK for unpinned :latest image in docker-compose.yml');
  });
});

describe('Async Resilience & Race Conditions — GitHub Scanner, OSV Pagination & Air-Gap', () => {
  it('handles GitHub rate limits (403/429), private repos, oversize Content-Length, and partial raw download failures', async () => {
    setNetworkModeGuard('LIVE_OSV');

    // 1. Rate-limit 429 handling
    globalThis.fetch = async () => new Response('rate limited', { status: 429 });
    await assert.rejects(() => scanPublicGitHubRepo('expressjs/express'), /rate limit/i);

    // 2. Private repo metadata rejection
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ private: true, default_branch: 'main' }), { status: 200 });
    await assert.rejects(() => scanPublicGitHubRepo('acme/secret-repo'), /Private repositories/i);

    // 3. Malicious default_branch rejection
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ private: false, default_branch: '../etc/passwd' }), { status: 200 });
    await assert.rejects(() => scanPublicGitHubRepo('acme/bad-branch'), /unsupported default branch/i);

    // 4. Partial failure + oversize Content-Length + treeTruncated propagation
    globalThis.fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/repos/acme/app/git/trees/')) {
        return new Response(
          JSON.stringify({
            truncated: true,
            tree: [
              { type: 'blob', path: 'package.json', size: 120 },
              { type: 'blob', path: 'services/a/pom.xml', size: 120 },
              { type: 'blob', path: 'services/b/go.mod', size: 120 },
            ],
          }),
          { status: 200 }
        );
      }
      if (url.includes('/repos/acme/app')) {
        return new Response(JSON.stringify({ private: false, default_branch: 'main' }), { status: 200 });
      }
      if (url.endsWith('/package.json')) {
        return new Response(JSON.stringify({ dependencies: { lodash: '4.17.20' } }), { status: 200 });
      }
      if (url.endsWith('/pom.xml')) {
        // Simulate server lying with huge Content-Length header (> 2 MB)
        return new Response('<project/>', {
          status: 200,
          headers: { 'content-length': String(5 * 1024 * 1024) },
        });
      }
      // Simulate transient 503 on go.mod
      return new Response('Service Unavailable', { status: 503 });
    };

    const result = await scanPublicGitHubRepo('acme/app');
    assert.equal(result.treeTruncated, true);
    assert.equal(result.failedCount, 2, 'Should report both oversize and 503 failed manifest downloads');
    assert.equal(result.files.length, 1, 'Valid package.json should survive oversize & 503 sibling failures');
    assert.equal(result.files[0].filename, 'acme/app/package.json');
  });

  it('caches clean GitHub scans within TTL and surfaces X-RateLimit-Reset wait time on 429', async () => {
    setNetworkModeGuard('LIVE_OSV');

    // Verify X-RateLimit-Reset formatting
    const futureResetSec = Math.floor(Date.now() / 1000) + 180;
    globalThis.fetch = async () =>
      new Response('rate limited', {
        status: 429,
        headers: { 'x-ratelimit-reset': String(futureResetSec) },
      });
    await assert.rejects(() => scanPublicGitHubRepo('expressjs/express'), /Resets in ~\d+ min/i);

    // Verify 5-minute local TTL cache prevents redundant GitHub API calls
    let apiCalls = 0;
    globalThis.fetch = async (input) => {
      apiCalls += 1;
      const url = typeof input === 'string' ? input : input.toString();
      if (url.includes('/git/trees/')) {
        return new Response(
          JSON.stringify({ tree: [{ type: 'blob', path: 'package.json', size: 40 }] }),
          { status: 200 }
        );
      }
      if (url.includes('/repos/')) {
        return new Response(JSON.stringify({ private: false, default_branch: 'main' }), { status: 200 });
      }
      return new Response(JSON.stringify({ dependencies: { express: '4.19.2' } }), { status: 200 });
    };

    const first = await scanPublicGitHubRepo('acme/cached-repo');
    assert.equal(first.fromCache, false);
    assert.equal(first.failedCount, 0);
    const callsAfterFirst = apiCalls;

    const second = await scanPublicGitHubRepo('acme/cached-repo');
    assert.equal(second.fromCache, true);
    assert.equal(apiCalls, callsAfterFirst, 'Cached repo scan must make zero additional GitHub API calls');
  });

  it('skips non-OSV ecosystems (Cloud / IaC, Docker), warns on partial hydration failure, and honors caller AbortSignal in guardedFetch', async () => {
    setNetworkModeGuard('LIVE_OSV');

    // 1. OSV must NOT send Cloud / IaC or Docker packages to api.osv.dev
    let osvBatches = 0;
    globalThis.fetch = async (input) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/v1/querybatch')) {
        osvBatches += 1;
        return new Response(
          JSON.stringify({
            results: [{ vulns: [{ id: 'GHSA-failing-hydrate', modified: '2026-01-01T00:00:00Z' }] }],
          }),
          { status: 200 }
        );
      }
      // Simulate transient 503 on advisory detail hydration
      return new Response('Service Unavailable', { status: 503 });
    };

    const nonOsvOnly = await queryVulnerabilitiesForPackages(
      [
        { id: 't1', ecosystem: 'Cloud / IaC', name: 'hashicorp/aws', version: '5.31.0', scope: 'runtime', sourceFile: 'versions.tf', sourceType: 'terraform-hcl' },
        { id: 'd1', ecosystem: 'Docker', name: 'node', version: '20-alpine', scope: 'runtime', sourceFile: 'Dockerfile', sourceType: 'Dockerfile' },
      ],
      'LIVE_OSV'
    );
    assert.equal(osvBatches, 0, 'Must never send Cloud / IaC or Docker ecosystems to OSV.dev');
    assert.equal(nonOsvOnly.liveQueriesCount, 0);

    // 2. Partial hydration failure must surface an explicit warning instead of silently dropping CVEs
    const partialRes = await queryVulnerabilitiesForPackages(
      [{ id: 'n1', ecosystem: 'npm', name: 'axios', version: '1.5.0', scope: 'runtime', sourceFile: 'package.json', sourceType: 'package.json' }],
      'LIVE_OSV'
    );
    assert.match(partialRes.errorMessage || '', /Partial OSV enrichment.*1 advisory hydration request failed/i);

    // 3. guardedFetch must pass a non-null combined AbortSignal even when caller supplies its own signal
    const callerCtrl = new AbortController();
    let seenSignal = null;
    globalThis.fetch = async (_input, init) => {
      seenSignal = init?.signal || null;
      return new Response('{}', { status: 200 });
    };
    await guardedFetch('https://api.osv.dev/v1/vulns/GHSA-1', { signal: callerCtrl.signal });
    assert.ok(seenSignal && seenSignal !== callerCtrl.signal, 'guardedFetch must wrap caller signal with internal timeout controller');

    // 4. OWASP DC XML must prefer <package><id>pkg:...</id></package> over preceding <cpe><id>
    const cpeBeforePurl = `<?xml version="1.0"?><analysis xmlns="https://jeremylong.github.io/DependencyCheck/dependency-check.2.5.xsd"><dependencies><dependency><fileName>snakeyaml-1.33.jar</fileName><identifiers><cpe><id>cpe:2.3:a:snakeyaml:1.33</id></cpe><package><id>pkg:maven/org.yaml/snakeyaml@1.33</id></package></identifiers><vulnerabilities><vulnerability><name>CVE-2022-1471</name><severity>CRITICAL</severity></vulnerability></vulnerabilities></dependency></dependencies></analysis>`;
    const odcRes = parseSingleDocument('dependency-check-report.xml', cpeBeforePurl);
    assert.equal(odcRes.ok, true);
    if (odcRes.ok) {
      assert.equal(odcRes.value.packages.length, 1);
      assert.equal(odcRes.value.packages[0].name, 'org.yaml:snakeyaml');
      assert.equal(odcRes.value.packages[0].version, '1.33');
    }

    // 5. Compact single-line Terraform HCL and prototype-safe workspace import
    const singleLineTf = parseTerraformHcl(
      `terraform { required_providers { aws = { source = "hashicorp/aws", version = "5.31.0" } } }`,
      'versions.tf'
    );
    assert.equal(singleLineTf.length, 1);
    assert.equal(singleLineTf[0].name, 'hashicorp/aws');

    const safeImported = sanitizeImportedWorkspace(
      '{"__proto__":{"polluted":true},"documents":[{"id":"d1","__proto__":{"x":1}}]}'
    );
    assert.equal(({}).polluted, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(safeImported.documents?.[0] || {}, '__proto__'), false);
  });

  it('aborts scanPublicGitHubRepo cleanly when AbortSignal fires mid-flight', async () => {
    setNetworkModeGuard('LIVE_OSV');
    const controller = new AbortController();

    globalThis.fetch = async (_input, init) => {
      return new Promise((_resolve, reject) => {
        const sig = init?.signal;
        if (sig?.aborted) {
          reject(new DOMException('Aborted', 'AbortError'));
          return;
        }
        sig?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    };

    const scanPromise = scanPublicGitHubRepo('expressjs/express', undefined, controller.signal);
    controller.abort();
    await assert.rejects(() => scanPromise, /Abort/i);
  });

  it('preserves exact package index mapping across OSV next_page_token pagination and falls back on HTTP 500', async () => {
    setNetworkModeGuard('LIVE_OSV');
    let batchCalls = 0;

    globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      if (url.endsWith('/v1/querybatch')) {
        batchCalls += 1;
        const body = JSON.parse(String(init?.body || '{}'));
        if (batchCalls === 1) {
          assert.equal(body.queries.length, 2);
          return new Response(
            JSON.stringify({
              results: [
                { vulns: [{ id: 'GHSA-pkg0-page1', modified: '2026-01-01T00:00:00Z' }] },
                {
                  vulns: [{ id: 'GHSA-pkg1-page1', modified: '2026-01-02T00:00:00Z' }],
                  next_page_token: 'tok-2',
                },
              ],
            }),
            { status: 200 }
          );
        }
        // Page 2 must ONLY re-query pkg1 with page_token: 'tok-2'
        assert.equal(body.queries.length, 1);
        assert.equal(body.queries[0].package.name, 'axios');
        assert.equal(body.queries[0].page_token, 'tok-2');
        return new Response(
          JSON.stringify({
            results: [{ vulns: [{ id: 'GHSA-pkg1-page2', modified: '2026-01-03T00:00:00Z' }] }],
          }),
          { status: 200 }
        );
      }

      if (url.includes('/v1/vulns/')) {
        const id = decodeURIComponent(url.split('/v1/vulns/')[1]);
        return new Response(
          JSON.stringify({
            id,
            modified: '2026-01-03T00:00:00Z',
            summary: `Advisory ${id}`,
            references: [{ type: 'ADVISORY', url: 'javascript:evil()' }],
          }),
          { status: 200 }
        );
      }

      return new Response('unexpected', { status: 500 });
    };

    const pkgs = [
      { id: '1', ecosystem: 'npm', name: 'lodash', version: '4.17.20', scope: 'runtime', sourceFile: 'package.json', sourceType: 'package.json' },
      { id: '2', ecosystem: 'npm', name: 'axios', version: '1.5.0', scope: 'runtime', sourceFile: 'package.json', sourceType: 'package.json' },
    ];

    const liveRes = await queryVulnerabilitiesForPackages(pkgs, 'LIVE_OSV');
    assert.equal(batchCalls, 2);
    const axiosAdvs = liveRes.advisoriesByPackageKey.get('npm::axios::1.5.0') || [];
    const axiosIds = axiosAdvs.map((a) => a.id);
    assert.ok(axiosIds.includes('GHSA-pkg1-page1'));
    assert.ok(axiosIds.includes('GHSA-pkg1-page2'), 'Page 2 advisory must map back to origIndex=1 (axios), not index 0');
    assert.equal(axiosAdvs.find((a) => a.id === 'GHSA-pkg1-page2')?.references?.length, 0, 'Unsafe javascript: reference must be stripped');

    // Graceful HTTP 500 fallback
    globalThis.fetch = async () => new Response('Internal Server Error', { status: 500 });
    const fallbackRes = await queryVulnerabilitiesForPackages(pkgs, 'LIVE_OSV');
    assert.equal(fallbackRes.airGapFallbackUsed, true);
    assert.match(fallbackRes.errorMessage || '', /HTTP 500/);
  });

  it('blocks outbound requests immediately when Air-Gap Mode toggles mid-sequence without leaking to fetch', async () => {
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls += 1;
      return new Response('{}', { status: 200 });
    };

    setNetworkModeGuard('LIVE_OSV');
    const first = await guardedFetch('https://api.osv.dev/v1/vulns/GHSA-test');
    assert.equal(first.status, 200);
    assert.equal(fetchCalls, 1);

    // Flip to Air-Gap before second call
    setNetworkModeGuard('AIR_GAPPED');
    await assert.rejects(
      () => guardedFetch('https://api.osv.dev/v1/vulns/GHSA-test-2'),
      AirGapBlockedError
    );
    assert.equal(fetchCalls, 1, 'Air-Gap must block before invoking underlying fetch');
    assert.ok(
      getNetworkAuditLog().some((e) => e.status === 'BLOCKED_AIRGAP' && e.url.includes('GHSA-test-2')),
      'Blocked attempt must be recorded in Network Audit Log'
    );
  });
});
