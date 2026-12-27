import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  AirGapBlockedError,
  clearNetworkAuditLog,
  guardedFetch,
  setNetworkModeGuard,
} from '@/src/lib/network-guard';
import { resolveImportedNetworkMode, sanitizeImportedWorkspace } from '@/src/lib/sanitize';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');

test('security-audit #1: sanitizeImportedWorkspace fails closed on missing/invalid networkMode and preserves explicit values', () => {
  const missing = sanitizeImportedWorkspace(JSON.stringify({ documents: [] }));
  assert.equal(missing.networkMode, 'AIR_GAPPED');

  const invalidStr = sanitizeImportedWorkspace(
    JSON.stringify({ networkMode: 'ONLINE', documents: [] })
  );
  assert.equal(invalidStr.networkMode, 'AIR_GAPPED');

  const invalidType = sanitizeImportedWorkspace(
    JSON.stringify({ networkMode: 123, documents: [] })
  );
  assert.equal(invalidType.networkMode, 'AIR_GAPPED');

  const explicitLive = sanitizeImportedWorkspace(
    JSON.stringify({ networkMode: 'LIVE_OSV', documents: [] })
  );
  assert.equal(explicitLive.networkMode, 'LIVE_OSV');

  const explicitAirGap = sanitizeImportedWorkspace(
    JSON.stringify({ networkMode: 'AIR_GAPPED', documents: [] })
  );
  assert.equal(explicitAirGap.networkMode, 'AIR_GAPPED');
});

test('security-audit #1: resolveImportedNetworkMode never silently downgrades AIR_GAPPED to LIVE_OSV', () => {
  assert.deepEqual(resolveImportedNetworkMode('AIR_GAPPED', 'LIVE_OSV'), {
    nextMode: 'AIR_GAPPED',
    preservedAirGap: true,
  });
  assert.deepEqual(resolveImportedNetworkMode('AIR_GAPPED', 'AIR_GAPPED'), {
    nextMode: 'AIR_GAPPED',
    preservedAirGap: false,
  });
  assert.deepEqual(resolveImportedNetworkMode('AIR_GAPPED', undefined), {
    nextMode: 'AIR_GAPPED',
    preservedAirGap: false,
  });
  assert.deepEqual(resolveImportedNetworkMode('LIVE_OSV', 'LIVE_OSV'), {
    nextMode: 'LIVE_OSV',
    preservedAirGap: false,
  });
  assert.deepEqual(resolveImportedNetworkMode('LIVE_OSV', 'AIR_GAPPED'), {
    nextMode: 'AIR_GAPPED',
    preservedAirGap: false,
  });
  assert.deepEqual(resolveImportedNetworkMode('LIVE_OSV', undefined), {
    nextMode: 'AIR_GAPPED',
    preservedAirGap: false,
  });
});

test('security-audit #2: nginx.conf repeats Content-Security-Policy header inside location /assets/', () => {
  const nginxConf = readFileSync(resolve(repoRoot, 'nginx.conf'), 'utf8');
  const serverCspMatch = nginxConf.match(
    /add_header\s+Content-Security-Policy\s+"([^"]+)"\s+always;/
  );
  assert.ok(serverCspMatch, 'server block must declare Content-Security-Policy with always');

  const assetsBlockMatch = nginxConf.match(/location\s+\/assets\/\s*\{([\s\S]*?)\}/);
  assert.ok(assetsBlockMatch, 'nginx.conf must declare location /assets/ block');

  const assetsCspMatch = assetsBlockMatch[1].match(
    /add_header\s+Content-Security-Policy\s+"([^"]+)"\s+always;/
  );
  assert.ok(assetsCspMatch, 'location /assets/ must repeat add_header Content-Security-Policy ... always;');
  assert.equal(
    assetsCspMatch[1],
    serverCspMatch[1],
    'location /assets/ CSP must match server-level CSP'
  );
});

test('security-audit #3: guardedFetch strips Authorization from Request objects when init.headers is omitted for non-GitHub hosts', async () => {
  const prevFetch = globalThis.fetch;
  const captured = [];

  try {
    clearNetworkAuditLog();
    setNetworkModeGuard('LIVE_OSV');

    globalThis.fetch = async (input, init) => {
      const effectiveRequest = new Request(input, init);
      captured.push({
        url: effectiveRequest.url,
        auth: effectiveRequest.headers.get('authorization'),
        contentType: effectiveRequest.headers.get('content-type'),
        accept: effectiveRequest.headers.get('accept'),
      });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const osvRequest = new Request('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ghp_must_not_leak_to_osv',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ queries: [] }),
    });
    await guardedFetch(osvRequest);

    assert.equal(captured.length, 1);
    assert.equal(captured[0].url, 'https://api.osv.dev/v1/querybatch');
    assert.equal(captured[0].auth, null);
    assert.equal(captured[0].contentType, 'application/json');
    // Caller's Request headers are cloned, not mutated
    assert.equal(osvRequest.headers.get('authorization'), 'Bearer ghp_must_not_leak_to_osv');

    // api.github.com Request keeps its Authorization header when init is omitted
    const ghRequest = new Request('https://api.github.com/repos/org/repo', {
      method: 'GET',
      headers: {
        Authorization: 'Bearer ghp_allowed_for_github',
        Accept: 'application/vnd.github+json',
      },
    });
    await guardedFetch(ghRequest);

    assert.equal(captured.length, 2);
    assert.equal(captured[1].auth, 'Bearer ghp_allowed_for_github');
    assert.equal(captured[1].accept, 'application/vnd.github+json');
  } finally {
    globalThis.fetch = prevFetch;
    setNetworkModeGuard('AIR_GAPPED');
    clearNetworkAuditLog();
  }
});

test('security-audit #4: guardedFetch enforces !hasPathTraversal and strict HTTP methods across all allowlisted feeds', async () => {
  const prevFetch = globalThis.fetch;
  let fetchCount = 0;

  try {
    clearNetworkAuditLog();
    setNetworkModeGuard('LIVE_OSV');

    globalThis.fetch = async () => {
      fetchCount += 1;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const traversalUrls = [
      'https://api.osv.dev/v1/%2e%2e/admin',
      'https://api.deps.dev/v3/systems/npm/packages/%2e%2e/secret',
      'https://storage.googleapis.com/osv-vulnerabilities/%2e%2e/other-bucket/file.json',
      'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=..',
      'https://www.cisa.gov/sites/default/files/feeds/%2e%2e/private.json',
      'https://raw.githubusercontent.com/cisagov/kev-data/%2e%2e/other/file.json',
      'https://api.github.com/advisories/%2e%2e/user',
      'https://api.first.org/data/v1/epss/%2e%2e/internal',
    ];

    for (const url of traversalUrls) {
      await assert.rejects(
        () => guardedFetch(url, { method: 'GET' }),
        AirGapBlockedError,
        `expected traversal URL to be blocked: ${url}`
      );
    }

    const readOnlyFeedUrls = [
      'https://api.deps.dev/v3/systems/npm/packages/lodash',
      'https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip',
      'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228',
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      'https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json',
      'https://api.github.com/advisories?per_page=1',
      'https://api.first.org/data/v1/epss?cve=CVE-2021-44228',
    ];

    for (const url of readOnlyFeedUrls) {
      for (const method of ['POST', 'PUT', 'DELETE', 'PATCH']) {
        await assert.rejects(
          () => guardedFetch(url, { method }),
          AirGapBlockedError,
          `expected ${method} to be blocked on read-only feed: ${url}`
        );
      }
      const res = await guardedFetch(url, { method: 'GET' });
      assert.equal(res.status, 200);
    }

    // api.osv.dev allows GET and POST, but blocks PUT/DELETE/PATCH
    for (const method of ['PUT', 'DELETE', 'PATCH']) {
      await assert.rejects(
        () => guardedFetch('https://api.osv.dev/v1/querybatch', { method }),
        AirGapBlockedError,
        `expected ${method} to be blocked on api.osv.dev`
      );
    }
    const osvGet = await guardedFetch('https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q', {
      method: 'GET',
    });
    assert.equal(osvGet.status, 200);
    const osvPost = await guardedFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      body: JSON.stringify({ queries: [] }),
    });
    assert.equal(osvPost.status, 200);

    assert.equal(fetchCount, readOnlyFeedUrls.length + 2);
  } finally {
    globalThis.fetch = prevFetch;
    setNetworkModeGuard('AIR_GAPPED');
    clearNetworkAuditLog();
  }
});
