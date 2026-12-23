/**
 * Golden (characterization) test for every manifest / SBOM / scanner parser.
 *
 * Runs each input in tests/fixtures/parser-corpus.mjs through the real ingestion entry point
 * (parseSingleDocument) and compares the normalized result with tests/fixtures/parser-golden.json.
 * Random ids and timestamps are masked; everything else (detected type, packages, versions,
 * scopes, ecosystems, CVEs, severities, summaries) must match exactly.
 *
 * To intentionally change parser behaviour, regenerate and review the diff:
 *   UPDATE_GOLDEN=1 npm test
 */
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import { fileURLToPath } from 'node:url';

import { parseSingleDocument } from '@/src/lib/document-service';
import { PARSER_CORPUS } from './fixtures/parser-corpus.mjs';

const GOLDEN_PATH = fileURLToPath(new URL('./fixtures/parser-golden.json', import.meta.url));
const GENERATED_ID = /^[a-z][a-z0-9]*-[0-9a-f]{8}-[0-9a-f]{3}$|^[a-z][a-z0-9]*-[0-9a-f]{12}$/;

function normalize(value) {
  if (Array.isArray(value)) return value.map(normalize);
  if (value && typeof value === 'object') {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (key === 'uploadedAt' || key === 'rawContent' || value[key] === undefined) continue;
      out[key] = normalize(value[key]);
    }
    return out;
  }
  if (typeof value === 'string' && GENERATED_ID.test(value)) return '<generated-id>';
  return value;
}

function run(entry) {
  const result = parseSingleDocument(entry.filename, entry.content);
  if (!result.ok) return { ok: false, error: result.error };
  const { doc, packages, vits, artifacts, kevCatalog } = result.value;
  return normalize({ ok: true, doc, packages, vits, artifacts, kevCatalog: kevCatalog ?? null });
}

const actual = Object.fromEntries(PARSER_CORPUS.map((entry) => [entry.name, run(entry)]));

if (process.env.UPDATE_GOLDEN) {
  writeFileSync(GOLDEN_PATH, `${JSON.stringify(actual, null, 2)}\n`);
}

const golden = JSON.parse(readFileSync(GOLDEN_PATH, 'utf8'));

describe('parser golden outputs', () => {
  it('corpus and golden file cover the same inputs', () => {
    assert.deepEqual(Object.keys(actual).sort(), Object.keys(golden).sort());
  });

  it('covers every SourceFileType at least once', () => {
    const types = new Set(Object.values(actual).map((r) => r.doc?.fileType));
    const required = [
      'pom.xml', 'build.gradle', 'csproj', 'package.json', 'package-lock.json', 'pnpm-lock.yaml',
      'yarn.lock', 'bun.lock', 'requirements.txt', 'pyproject.toml', 'poetry.lock', 'uv.lock',
      'go.mod', 'Cargo.toml', 'Cargo.lock', 'composer.lock', 'Gemfile.lock', 'github-actions',
      'Dockerfile', 'container-yaml', 'terraform-hcl', 'cyclonedx-sbom', 'cyclonedx-xml',
      'spdx-sbom', 'owasp-dc-xml', 'trivy-json', 'grype-json', 'sarif', 'scanner-json',
      'servicenow-vit', 'jfrog-xray', 'prisma-cloud', 'cisa-kev',
    ];
    assert.deepEqual(required.filter((t) => !types.has(t)), []);
  });

  for (const entry of PARSER_CORPUS) {
    it(entry.name, () => {
      const result = actual[entry.name];
      assert.equal(result.ok, true, `parse failed: ${result.error}`);
      if (entry.expectType) assert.equal(result.doc.fileType, entry.expectType);
      assert.ok(result.doc.itemCount > 0, 'fixture should produce at least one item');
      assert.deepEqual(result, golden[entry.name]);
    });
  }
});
