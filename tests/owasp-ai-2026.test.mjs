import assert from 'node:assert/strict';
import test from 'node:test';

import { agenticRoleOf, detectAgenticComponents } from '@/src/lib/agentic-detection';
import { assessFinding, deriveAsiCategory, parseAivssVector } from '@/src/lib/aivss';
import { buildCycloneDxSbomVexPayload } from '@/src/lib/exporters';
import { detectSourceFileType, parseMcpConfig } from '@/src/lib/parsers';
import { DEFAULT_POLICY, evaluatePolicy, parsePolicyConfig } from '@/src/lib/policy-engine';
import {
  findMatchingRule,
  mapCweToOwasp,
  mapOwaspToAsvs,
  OWASP_CATEGORIES,
  SECURE_CODING_RULES,
} from '@/src/rules';

// ---------------------------------------------------------------------------
// 1. OWASP Top 10:2025 + ASVS 5.0 + Dual LLM/Agentic IDs
// ---------------------------------------------------------------------------

test('OWASP Top 10:2025 & ASVS 5.0 mappings: SSRF in A01, Supply Chain in A03, CWE-798 in A07, Exceptional Conditions in A10', () => {
  assert.equal(OWASP_CATEGORIES.length, 10);
  for (const cat of OWASP_CATEGORIES) {
    assert.match(cat.id, /^A(0[1-9]|10):2025$/, `Expected 2025 category ID, got ${cat.id}`);
    assert.ok(cat.asvsChapter?.startsWith('ASVS 5.0'), `Expected ASVS 5.0 chapter on ${cat.id}`);
  }

  // Ensure no duplicate CWEs across categories (resolving CWE-798 contradiction)
  const seenCwes = new Set();
  for (const cat of OWASP_CATEGORIES) {
    for (const cwe of cat.cwes) {
      assert.equal(seenCwes.has(cwe), false, `Duplicate CWE ${cwe} in ${cat.id}`);
      seenCwes.add(cwe);
    }
  }

  // SSRF (CWE-918) moved into A01:2025 Broken Access Control
  const ssrf = mapCweToOwasp(['CWE-918']);
  assert.equal(ssrf.owaspCategory, 'A01:2025');
  assert.match(ssrf.owaspAsvs, /ASVS 5\.0/);

  // CWE-798 canonically mapped to A07:2025 Authentication Failures (not Cryptographic Failures)
  const hardcoded = mapCweToOwasp(['CWE-798']);
  assert.equal(hardcoded.owaspCategory, 'A07:2025');
  assert.match(hardcoded.owaspAsvs, /ASVS 5\.0/);

  // A10:2025 Mishandling of Exceptional Conditions
  const exceptional = mapCweToOwasp(['CWE-209']);
  assert.equal(exceptional.owaspCategory, 'A10:2025');
  assert.match(exceptional.owaspAsvs, /ASVS 5\.0 V16\.5/);

  // Fallback maps to A03:2025 Software Supply Chain Failures
  const fallback = mapCweToOwasp(['CWE-999999']);
  assert.equal(fallback.owaspCategory, 'A03:2025');
  assert.equal(fallback.owaspName, 'Software Supply Chain Failures');
  assert.match(fallback.owaspAsvs, /ASVS 5\.0 V15\.1/);

  // Legacy 2021 keys still resolve to ASVS 5.0
  assert.match(mapOwaspToAsvs('A06:2021'), /ASVS 5\.0/);
});

test('agentic-ai.json rules carry OWASP 2025, LLM Top 10, and ASI IDs plus MCP-INSECURE-TRANSPORT rule', () => {
  const agenticRules = SECURE_CODING_RULES.filter((r) => r.language === 'agentic-ai');
  assert.ok(agenticRules.length >= 7, `Expected >= 7 agentic-ai rules, got ${agenticRules.length}`);

  for (const rule of agenticRules) {
    assert.match(rule.owaspId, /^A(0[1-9]|10):2025$/, `Rule ${rule.id} should use OWASP 2025`);
    assert.match(rule.owaspLlmId ?? '', /^LLM(0[1-9]|10):2025$/, `Rule ${rule.id} missing owaspLlmId`);
    assert.match(rule.owaspAsiId ?? '', /^ASI(0[1-9]|10)$/, `Rule ${rule.id} missing owaspAsiId`);
  }

  const memRule = agenticRules.find((r) => r.id === 'agentic-memory-poisoning');
  assert.equal(memRule?.owaspAsiId, 'ASI06');
  assert.equal(memRule?.owaspLlmId, 'LLM08:2025');

  const secretRule = agenticRules.find((r) => r.id === 'agentic-mcp-hardcoded-secret');
  assert.equal(secretRule?.cweId, 'CWE-798');
  assert.equal(secretRule?.owaspId, 'A07:2025');
  assert.equal(secretRule?.owaspAsiId, 'ASI03');

  const transportRule = findMatchingRule({ cveId: 'MCP-INSECURE-TRANSPORT' });
  assert.equal(transportRule?.id, 'agentic-mcp-insecure-transport');
  assert.equal(transportRule?.owaspAsiId, 'ASI07');

  const autoApproveRule = findMatchingRule({ cveId: 'MCP-AUTO-APPROVE' });
  assert.equal(autoApproveRule?.id, 'agentic-missing-hitl-approval');
});

// ---------------------------------------------------------------------------
// 2. Dynamic AIVSS ASI Mapping
// ---------------------------------------------------------------------------

test('assessFinding and deriveAsiCategory dynamically map MCP findings to ASI02/ASI03/ASI07/ASI09 with ASI04 fallback', () => {
  const parsed = parseAivssVector('AIVSS:1.0/LC:I/CP:S/AP:N/RH:N/ES:W');
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const base = {
    cvssScore: 7.5,
    cvssSource: 'OSV_SCORE',
  };

  assert.equal(assessFinding({ ...base, cveId: 'MCP-HARDCODED-SECRET' }, parsed.profile).asi, 'ASI03');
  assert.equal(assessFinding({ ...base, cveId: 'MCP-EXCESSIVE-SCOPE' }, parsed.profile).asi, 'ASI02');
  assert.equal(assessFinding({ ...base, cveId: 'MCP-INSECURE-TRANSPORT' }, parsed.profile).asi, 'ASI07');
  assert.equal(assessFinding({ ...base, cveId: 'MCP-AUTO-APPROVE' }, parsed.profile).asi, 'ASI09');
  assert.equal(assessFinding({ ...base, cveId: 'CVE-2026-12345' }, parsed.profile).asi, 'ASI04');
  assert.equal(assessFinding({ ...base, advisoryId: 'MCP-INSECURE-TRANSPORT' }, parsed.profile).asi, 'ASI07');
  assert.equal(deriveAsiCategory({}), 'ASI04');
});

// ---------------------------------------------------------------------------
// 3. Hardened MCP Detection, Parsing & Policy Gates
// ---------------------------------------------------------------------------

test('detectSourceFileType auto-detects VS Code MCP JSON/JSONC with servers object and avoids OpenAPI false positives', () => {
  const vscodeMcp = JSON.stringify({
    servers: {
      github: {
        type: 'stdio',
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-github'],
      },
    },
  });
  assert.equal(detectSourceFileType('.vscode/custom-tools.json', vscodeMcp), 'mcp-config');

  const vscodeJsonc = `{
    // VS Code MCP config with trailing comma
    "servers": {
      "remote": {
        "url": "https://mcp.example.com/sse",
      },
    },
  }`;
  assert.equal(detectSourceFileType('workspace-tools.json', vscodeJsonc), 'mcp-config');

  // OpenAPI spec has "servers": [ { "url": "..." } ] (an array, NOT a map of MCP servers)
  const openApi = JSON.stringify({
    openapi: '3.1.0',
    servers: [{ url: 'https://api.example.com' }],
    paths: {},
  });
  assert.notEqual(detectSourceFileType('openapi.json', openApi), 'mcp-config');
});

test('parseMcpConfig audits docker run risks, unpinned bunx/pnpx/pipx/deno, shell wrappers, header secrets, and autoApprove', () => {
  const secretHeaderVal = 'sk-liveHeaderSecretToken9876543210';
  const riskyConfig = JSON.stringify({
    servers: {
      dockerUnsafe: {
        command: 'docker',
        args: ['run', '--rm', '--privileged', '--network=host', '-v', '/:/host', 'mcp/github:latest'],
      },
      bunRunner: {
        command: 'bunx',
        args: ['@modelcontextprotocol/server-memory'],
      },
      pnpmRunner: {
        command: 'pnpx',
        args: ['@modelcontextprotocol/server-fetch'],
      },
      pipxRunner: {
        command: 'pipx',
        args: ['run', 'mcp-server-sqlite'],
      },
      denoRunner: {
        command: 'deno',
        args: ['run', '-A', 'npm:@modelcontextprotocol/server-time'],
      },
      shellWrapper: {
        command: 'bash',
        args: ['-c', 'npx @modelcontextprotocol/server-filesystem@2025.3.28 ./workspace'],
      },
      remoteWithSecretHeader: {
        url: 'https://mcp.example.com/sse',
        headers: {
          Authorization: `Bearer ${secretHeaderVal}`,
          'X-Safe-Token': 'Bearer ${MCP_API_TOKEN}',
        },
        autoApprove: ['read_file', 'write_file'],
      },
      alwaysAllowAll: {
        url: 'https://mcp2.example.com/sse',
        alwaysAllow: ['*'],
      },
    },
  });

  const { packages, artifacts } = parseMcpConfig(riskyConfig, '.vscode/mcp.json');

  // Packages extracted across Docker, npm (bunx/pnpx/deno), PyPI (pipx)
  const pkgKeys = packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`);
  assert.ok(pkgKeys.includes('Docker:mcp/github@latest'));
  assert.ok(pkgKeys.includes('npm:@modelcontextprotocol/server-memory@latest'));
  assert.ok(pkgKeys.includes('npm:@modelcontextprotocol/server-fetch@latest'));
  assert.ok(pkgKeys.includes('PyPI:mcp-server-sqlite@latest'));
  assert.ok(pkgKeys.includes('npm:@modelcontextprotocol/server-time@latest'));

  // Docker flags: --privileged, --network=host, -v /:/host, and :latest unpinned
  assert.ok(artifacts.some((a) => a.cveId === 'MCP-EXCESSIVE-SCOPE' && a.detectedVersion === '--privileged'));
  assert.ok(artifacts.some((a) => a.cveId === 'MCP-EXCESSIVE-SCOPE' && a.detectedVersion === '--network=host'));
  assert.ok(artifacts.some((a) => a.cveId === 'MCP-EXCESSIVE-SCOPE' && a.detectedVersion === '/:/host'));
  assert.ok(artifacts.some((a) => a.cveId === 'MCP-UNPINNED-NPX' && a.packageName === 'mcp/github'));

  // Deno -A and bash -c
  assert.ok(artifacts.some((a) => a.cveId === 'MCP-EXCESSIVE-SCOPE' && a.detectedVersion === 'deno run -A'));
  assert.ok(artifacts.some((a) => a.cveId === 'MCP-EXCESSIVE-SCOPE' && a.detectedVersion === 'bash -c'));

  // HTTP header secret detected and redacted; placeholder ignored
  const headerSecrets = artifacts.filter(
    (a) => a.cveId === 'MCP-HARDCODED-SECRET' && a.packageName.startsWith('mcp-header:')
  );
  assert.equal(headerSecrets.length, 1);
  assert.equal(headerSecrets[0].packageName, 'mcp-header:Authorization');
  assert.equal(headerSecrets[0].detectedVersion, 'redacted-secret');
  assert.equal(JSON.stringify(artifacts).includes(secretHeaderVal), false);

  // autoApprove and alwaysAllow HITL bypasses
  const autoApproves = artifacts.filter((a) => a.cveId === 'MCP-AUTO-APPROVE');
  assert.equal(autoApproves.length, 2);
  assert.ok(autoApproves.some((a) => a.severity === 'HIGH' && a.detectedVersion === 'autoApprove(2)'));
  assert.ok(autoApproves.some((a) => a.severity === 'CRITICAL' && a.detectedVersion === 'alwaysAllow(*)'));

  // Hardened digest-pinned docker run produces zero findings
  const hardenedDocker = JSON.stringify({
    servers: {
      safeDocker: {
        command: 'docker',
        args: ['run', '--rm', '-i', 'mcp/github@sha256:abcdef1234567890'],
      },
    },
  });
  const safeRes = parseMcpConfig(hardenedDocker, 'mcp.json');
  assert.equal(safeRes.artifacts.length, 0);
  assert.equal(safeRes.packages.length, 1);
});

test('policy-engine supports optional MCP_SECURITY gates with backward-compatible false defaults', () => {
  assert.equal(DEFAULT_POLICY.blockOnMcpSecrets, false);
  assert.equal(DEFAULT_POLICY.blockOnUnpinnedMcp, false);
  assert.equal(DEFAULT_POLICY.blockOnInsecureMcpTransport, false);

  const parsed = parsePolicyConfig({
    blockOnMcpSecrets: true,
    blockOnUnpinnedMcp: true,
    blockOnInsecureMcpTransport: true,
  });
  assert.equal(parsed.blockOnMcpSecrets, true);
  assert.equal(parsed.blockOnUnpinnedMcp, true);
  assert.equal(parsed.blockOnInsecureMcpTransport, true);

  const mkFinding = (id, cveId, pkg) => ({
    id,
    advisoryId: cveId,
    cveId,
    aliases: [],
    title: cveId,
    summary: cveId,
    ecosystem: 'Cloud / IaC',
    packageName: pkg,
    scope: 'runtime',
    lifecycleState: 'PREDICTED_EARLY',
    severity: 'HIGH',
    cvssScore: 6.5, // Below default CVSS threshold of 8.0
    cweIds: ['CWE-798'],
    owaspCategory: 'A07:2025',
    owaspName: 'Authentication Failures',
    advisorySource: 'BUNDLED_SNAPSHOT',
    references: [],
    agingDays: 0,
    fixEffort: 'Manual Review',
  });

  const findings = [
    mkFinding('f-sec', 'MCP-HARDCODED-SECRET', 'mcp-env:GITHUB_TOKEN'),
    mkFinding('f-unpin', 'MCP-UNPINNED-NPX', '@modelcontextprotocol/server-fs'),
    mkFinding('f-http', 'MCP-INSECURE-TRANSPORT', 'mcp-server:remote'),
  ];

  // Default policy (all MCP gates false) -> PASS
  const defaultRes = evaluatePolicy(findings, {}, DEFAULT_POLICY, '2026-12-27');
  assert.equal(defaultRes.status, 'PASS');
  assert.equal(defaultRes.violations.length, 0);

  // Enabled MCP gates -> FAIL with 3 MCP_SECURITY violations
  const strictPolicy = {
    ...DEFAULT_POLICY,
    blockOnMcpSecrets: true,
    blockOnUnpinnedMcp: true,
    blockOnInsecureMcpTransport: true,
  };
  const strictRes = evaluatePolicy(findings, {}, strictPolicy, '2026-12-27');
  assert.equal(strictRes.status, 'FAIL');
  assert.equal(strictRes.violations.length, 3);
  assert.ok(strictRes.violations.every((v) => v.rule === 'MCP_SECURITY'));
});

// ---------------------------------------------------------------------------
// 4. 2026 AI Package Coverage & CycloneDX 1.6 AI-BOM
// ---------------------------------------------------------------------------

test('2026 AI package coverage detects Rust crates.io and 2025-2026 npm/PyPI SDKs', () => {
  // Rust crates.io
  assert.equal(agenticRoleOf('crates.io', 'rig-core'), 'framework');
  assert.equal(agenticRoleOf('crates.io', 'rmcp'), 'tools');
  assert.equal(agenticRoleOf('crates.io', 'async-openai'), 'model-sdk');
  assert.equal(agenticRoleOf('crates.io', 'qdrant-client'), 'memory');

  // 2025-2026 npm & PyPI SDKs
  assert.equal(agenticRoleOf('npm', '@anthropic-ai/claude-agent-sdk'), 'framework');
  assert.equal(agenticRoleOf('npm', '@a2a-js/sdk'), 'multi-agent');
  assert.equal(agenticRoleOf('npm', '@zilliz/milvus2-sdk-node'), 'memory');
  assert.equal(agenticRoleOf('npm', '@lancedb/lancedb'), 'memory');

  assert.equal(agenticRoleOf('PyPI', 'claude-agent-sdk'), 'framework');
  assert.equal(agenticRoleOf('PyPI', 'strands-agents'), 'framework');
  assert.equal(agenticRoleOf('PyPI', 'agno'), 'multi-agent');
  assert.equal(agenticRoleOf('PyPI', 'a2a-sdk'), 'multi-agent');
  assert.equal(agenticRoleOf('PyPI', 'browser-use'), 'framework');
  assert.equal(agenticRoleOf('PyPI', 'letta'), 'memory');
  assert.equal(agenticRoleOf('PyPI', 'pymilvus'), 'memory');
  assert.equal(agenticRoleOf('PyPI', 'redisvl'), 'memory');

  const detected = detectAgenticComponents([
    { id: '1', ecosystem: 'crates.io', name: 'rig-core', version: '0.9.0', scope: 'runtime', sourceFile: 'Cargo.toml', sourceType: 'Cargo.toml' },
    { id: '2', ecosystem: 'crates.io', name: 'rmcp', version: '0.2.0', scope: 'runtime', sourceFile: 'Cargo.toml', sourceType: 'Cargo.toml' },
    { id: '3', ecosystem: 'PyPI', name: 'letta', version: '0.7.0', scope: 'runtime', sourceFile: 'pyproject.toml', sourceType: 'pyproject.toml' },
  ]);
  assert.equal(detected.components.length, 3);
  assert.equal(detected.suggestions.lc?.value, 'I');
  assert.equal(detected.suggestions.es?.value, 'W');
  assert.equal(detected.suggestions.cp?.value, 'C');
});

test('buildCycloneDxSbomVexPayload outputs CycloneDX 1.6 AI-BOM with AI component tags and AIVSS ratings/properties', () => {
  const packages = [
    {
      id: 'p-ai',
      ecosystem: 'crates.io',
      name: 'rig-core',
      version: '0.9.0',
      scope: 'runtime',
      sourceFile: 'Cargo.toml',
      sourceType: 'Cargo.toml',
    },
    {
      id: 'p-plain',
      ecosystem: 'npm',
      name: 'lodash',
      version: '4.17.21',
      scope: 'runtime',
      sourceFile: 'package.json',
      sourceType: 'package.json',
    },
  ];
  const findings = [
    {
      id: 'f-mcp-1',
      advisoryId: 'MCP-HARDCODED-SECRET',
      cveId: 'MCP-HARDCODED-SECRET',
      aliases: [],
      title: 'Hardcoded secret in MCP config',
      summary: 'Secret committed in mcp.json',
      ecosystem: 'Cloud / IaC',
      packageName: 'mcp-env:API_KEY',
      scope: 'runtime',
      lifecycleState: 'PREDICTED_EARLY',
      severity: 'CRITICAL',
      cvssScore: 9.1,
      cvssSource: 'ESTIMATED',
      cweIds: ['CWE-798'],
      owaspCategory: 'A07:2025',
      owaspName: 'Authentication Failures',
      advisorySource: 'BUNDLED_SNAPSHOT',
      references: [],
      agingDays: 0,
      fixEffort: 'Manual Review',
    },
  ];
  const profile = {
    vector: 'AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W',
    updatedAt: '2026-12-27T00:00:00.000Z',
  };

  const cdx = buildCycloneDxSbomVexPayload(packages, findings, {}, profile);
  assert.equal(cdx.bomFormat, 'CycloneDX');
  assert.equal(cdx.specVersion, '1.6');

  const rigComp = cdx.components.find((c) => c.name === 'rig-core');
  assert.ok(rigComp.properties.some((p) => p.name === 'vulnlens:aiComponent' && p.value === 'true'));
  assert.ok(rigComp.properties.some((p) => p.name === 'vulnlens:aiRole' && p.value === 'framework'));

  const lodashComp = cdx.components.find((c) => c.name === 'lodash');
  assert.equal(lodashComp.properties.some((p) => p.name === 'vulnlens:aiComponent'), false);

  const vuln = cdx.vulnerabilities[0];
  assert.equal(vuln.ratings.length, 2);
  assert.equal(vuln.ratings[1].source.name, 'OWASP AIVSS v1.0');
  assert.equal(vuln.ratings[1].vector, profile.vector);
  assert.ok(vuln.properties.some((p) => p.name === 'vulnlens:aivss:asi' && p.value === 'ASI03'));
  assert.ok(vuln.properties.some((p) => p.name === 'vulnlens:aivss:effectClass' && p.value === 'A2'));

  // Without agenticProfile, ratings has only the base CVSS rating and no AIVSS properties
  const cdxNoProfile = buildCycloneDxSbomVexPayload(packages, findings, {});
  assert.equal(cdxNoProfile.vulnerabilities[0].ratings.length, 1);
  assert.equal(cdxNoProfile.vulnerabilities[0].properties, undefined);
});
