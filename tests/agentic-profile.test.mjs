import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { AGENTIC_PACKAGE_RULES } from '@/src/data/agentic-packages';
import {
  agenticRoleOf,
  detectAgenticComponents,
  parseAgenticProfileSetting,
} from '@/src/lib/agentic-detection';
import { parseAivssVector } from '@/src/lib/aivss';
import { migrateAndValidateWorkspaceSnapshot } from '@/src/lib/indexeddb';
import { sanitizeImportedWorkspace } from '@/src/lib/sanitize';
import { buildWorkspaceSnapshot } from '@/src/lib/workspace-snapshot';

let seq = 0;
function pkg(ecosystem, name, scope = 'runtime') {
  seq += 1;
  return {
    id: `p${seq}`,
    ecosystem,
    name,
    version: '1.0.0',
    scope,
    sourceFile: ecosystem === 'PyPI' ? 'requirements.txt' : 'package.json',
    sourceType: 'NPM',
  };
}

const VALID = 'AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W';

describe('agenticRoleOf (package catalogue)', () => {
  it('recognises exact names, scoped prefixes and Maven group prefixes', () => {
    assert.equal(agenticRoleOf('npm', 'langchain'), 'framework');
    assert.equal(agenticRoleOf('npm', '@langchain/openai'), 'framework');
    assert.equal(agenticRoleOf('npm', '@langchain/langgraph'), 'multi-agent');
    assert.equal(agenticRoleOf('npm', '@modelcontextprotocol/sdk'), 'tools');
    assert.equal(agenticRoleOf('Maven', 'dev.langchain4j:langchain4j-open-ai'), 'framework');
    assert.equal(agenticRoleOf('NuGet', 'Microsoft.SemanticKernel'), 'framework');
    assert.equal(agenticRoleOf('NuGet', 'Microsoft.SemanticKernel.Connectors.OpenAI'), 'framework');
  });

  it('normalises PyPI names the way pip does', () => {
    assert.equal(agenticRoleOf('PyPI', 'LangChain_Community'), 'framework');
    assert.equal(agenticRoleOf('PyPI', 'llama.index'), 'framework');
    assert.equal(agenticRoleOf('PyPI', 'Qdrant_Client'), 'memory');
    assert.equal(agenticRoleOf('PyPI', 'crewai'), 'multi-agent');
  });

  it('matches Go modules with a version or sub-package suffix', () => {
    assert.equal(agenticRoleOf('Go', 'github.com/tmc/langchaingo'), 'framework');
    assert.equal(agenticRoleOf('Go', 'github.com/openai/openai-go/v2'), 'model-sdk');
    assert.equal(agenticRoleOf('Go', 'github.com/tmc/langchaingo-fork'), null);
  });

  it('does not match look-alikes or other ecosystems', () => {
    assert.equal(agenticRoleOf('npm', 'langchainx'), null);
    assert.equal(agenticRoleOf('npm', 'express'), null);
    assert.equal(agenticRoleOf('PyPI', 'ai'), null);
    assert.equal(agenticRoleOf('Maven', 'langchain'), null);
  });

  it('has no duplicate rules', () => {
    const keys = AGENTIC_PACKAGE_RULES.map((r) => `${r.ecosystem}:${r.pattern}`);
    assert.equal(new Set(keys).size, keys.length);
  });
});

describe('detectAgenticComponents', () => {
  it('finds nothing and suggests nothing in a repo without AI packages', () => {
    const result = detectAgenticComponents([pkg('npm', 'express'), pkg('npm', 'lodash')]);
    assert.deepEqual(result.components, []);
    assert.deepEqual(result.suggestions, {});
  });

  it('suggests answers for a LangGraph + MCP + vector store agent, with reasons', () => {
    const result = detectAgenticComponents([
      pkg('PyPI', 'langgraph'),
      pkg('PyPI', 'langchain-openai'),
      pkg('PyPI', 'mcp'),
      pkg('PyPI', 'chromadb'),
      pkg('PyPI', 'fastapi'),
    ]);
    assert.equal(result.components.length, 4);
    assert.equal(result.suggestions.lc?.value, 'I');
    assert.equal(result.suggestions.cp?.value, 'C');
    assert.equal(result.suggestions.ap?.value, 'C');
    assert.equal(result.suggestions.es?.value, 'W');
    assert.equal(result.suggestions.rh, undefined, 'reward hacking needs a person to judge');
    assert.match(result.suggestions.cp.reason, /chromadb/);
    assert.deepEqual(result.suggestions.es.packages, ['mcp']);
  });

  it('suggests only LC for a plain model SDK', () => {
    const result = detectAgenticComponents([pkg('npm', 'openai')]);
    assert.deepEqual(Object.keys(result.suggestions), ['lc']);
  });

  it('lists dev-only AI packages but never suggests from them', () => {
    const result = detectAgenticComponents([pkg('npm', '@modelcontextprotocol/sdk', 'dev')]);
    assert.equal(result.components.length, 1);
    assert.equal(result.components[0].scope, 'dev');
    assert.deepEqual(result.suggestions, {});
  });

  it('lists a package once, preferring its runtime use', () => {
    const result = detectAgenticComponents([
      pkg('npm', 'langchain', 'dev'),
      pkg('npm', 'langchain', 'runtime'),
      pkg('npm', 'langchain', 'dev'),
    ]);
    assert.equal(result.components.length, 1);
    assert.equal(result.components[0].scope, 'runtime');
  });

  it('shortens long package lists in the reason', () => {
    const names = ['openai', 'langchain', 'llamaindex', 'ai', 'ollama'];
    const result = detectAgenticComponents(names.map((n) => pkg('npm', n)));
    assert.match(result.suggestions.lc.reason, /and 2 more/);
  });
});

describe('parseAgenticProfileSetting', () => {
  it('accepts a valid vector and keeps a valid timestamp', () => {
    const at = '2026-12-24T10:00:00.000Z';
    assert.deepEqual(parseAgenticProfileSetting({ vector: VALID, updatedAt: at }), { vector: VALID, updatedAt: at });
  });

  it('rejects anything that is not a valid AIVSS:1.0 vector', () => {
    for (const raw of [
      null,
      undefined,
      'AIVSS:1.0/LC:I/CP:C/AP:N/RH:N/ES:W',
      [],
      {},
      { vector: 42 },
      { vector: 'AIVSS:1.0/LC:I/CP:C' },
      { vector: 'AIVSS:1.0/CP:C/LC:I/AP:N/RH:N/ES:W' },
      { vector: `${VALID}/${'X'.repeat(300)}` },
    ]) {
      assert.equal(parseAgenticProfileSetting(raw), null, JSON.stringify(raw));
    }
  });

  it('replaces a missing or invalid timestamp instead of failing', () => {
    assert.equal(parseAgenticProfileSetting({ vector: VALID, updatedAt: 'yesterday' })?.updatedAt, new Date(0).toISOString());
    assert.equal(parseAgenticProfileSetting({ vector: VALID })?.vector, VALID);
  });

  it('stores the canonical vector', () => {
    const stored = parseAgenticProfileSetting({ vector: VALID });
    assert.ok(stored && parseAivssVector(stored.vector).ok);
  });
});

describe('agentic profile persistence', () => {
  const state = {
    networkMode: 'LIVE_OSV',
    userRole: 'dev',
    themeMode: 'light',
    alertCvssThreshold: 8,
    browserNotificationsEnabled: false,
    intelligenceSource: 'UNIFIED',
    refreshIntervalMinutes: 5,
    activeProfileId: 'profile-all',
    customProfiles: [],
    policyConfig: undefined,
    agenticProfile: { vector: VALID, updatedAt: '2026-12-24T10:00:00.000Z' },
    documents: [],
    packages: [],
    vitRecords: [],
    artifactRecords: [],
    findings: [],
    triageNotes: {},
    customKevCatalog: null,
  };

  it('is saved in the snapshot and survives a reload from IndexedDB', () => {
    const snapshot = buildWorkspaceSnapshot(state, 3);
    assert.deepEqual(snapshot.agenticProfile, state.agenticProfile);
    const loaded = migrateAndValidateWorkspaceSnapshot(JSON.parse(JSON.stringify(snapshot)));
    assert.deepEqual(loaded?.agenticProfile, state.agenticProfile);
  });

  it('loads as "not set" from older or tampered snapshots', () => {
    assert.equal(migrateAndValidateWorkspaceSnapshot({ version: '3' })?.agenticProfile, null);
    assert.equal(
      migrateAndValidateWorkspaceSnapshot({ version: '3', agenticProfile: { vector: 'AIVSS:9/LC:Q' } })?.agenticProfile,
      null
    );
  });

  it('is imported from a workspace file, cleared when invalid, and left alone when absent', () => {
    const base = { networkMode: 'LIVE_OSV', documents: [], findings: [] };
    assert.deepEqual(
      sanitizeImportedWorkspace(JSON.stringify({ ...base, agenticProfile: state.agenticProfile })).agenticProfile,
      state.agenticProfile
    );
    assert.equal(
      sanitizeImportedWorkspace(JSON.stringify({ ...base, agenticProfile: { vector: '<script>' } })).agenticProfile,
      null
    );
    assert.equal(sanitizeImportedWorkspace(JSON.stringify({ ...base, agenticProfile: null })).agenticProfile, null);
    assert.equal(sanitizeImportedWorkspace(JSON.stringify(base)).agenticProfile, undefined);
  });
});
