import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import { before, describe, it } from 'node:test';

import {
  computeBackoffDelay,
  isRetryableStatus,
  mapWithConcurrency,
  parseRetryAfter,
  resilientFetch,
} from '@/src/lib/http-resilience';
import {
  getCachedOsvAdvisory,
  getStorageStats,
  pruneOsvCache,
  putCachedOsvAdvisory,
} from '@/src/lib/indexeddb';
import { AirGapBlockedError, guardedFetch, setNetworkModeGuard } from '@/src/lib/network-guard';

const DB_NAME = 'vulnlens_local_workbench_v1';
const noSleep = async () => {};

function res(status, headers = {}) {
  return new Response(status === 204 ? null : 'body', { status, headers });
}

/** Fake fetch that returns (or throws) the queued outcomes in order and records each call. */
function scripted(outcomes) {
  const calls = [];
  const fetchImpl = async (input, init) => {
    calls.push({ input, init });
    const next = outcomes[Math.min(calls.length - 1, outcomes.length - 1)];
    if (next instanceof Error) throw next;
    return typeof next === 'function' ? next() : next;
  };
  return { fetchImpl, calls };
}

// ---------------------------------------------------------------------------
// Must run first: opens a v2 database exactly like the previous release did,
// before the app module opens (and upgrades) it.
// ---------------------------------------------------------------------------
describe('IndexedDB v2 -> v3 upgrade', () => {
  before(async () => {
    await new Promise((resolve, reject) => {
      const del = indexedDB.deleteDatabase(DB_NAME);
      del.onsuccess = resolve;
      del.onerror = () => reject(del.error);
    });
    await new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME, 2);
      req.onupgradeneeded = () => {
        const db = req.result;
        db.createObjectStore('workspace', { keyPath: 'key' });
        const osv = db.createObjectStore('osv_cache', { keyPath: 'cacheKey' });
        osv.createIndex('by_id', 'id', { unique: false });
        db.createObjectStore('triage_notes', { keyPath: 'findingId' });
        db.createObjectStore('radar_cache', { keyPath: 'key' });
        osv.put({
          cacheKey: 'GHSA-old-1::2024-01-01',
          id: 'GHSA-old-1',
          modified: '2024-01-01',
          cachedAt: '2024-01-02T00:00:00.000Z',
          advisory: { id: 'GHSA-old-1', modified: '2024-01-01', summary: 'pre-upgrade' },
        });
      };
      req.onsuccess = () => {
        req.result.close();
        resolve();
      };
      req.onerror = () => reject(req.error);
    });
  });

  it('keeps existing cached advisories and adds the by_cachedAt and scan_history indexes', async () => {
    const cached = await getCachedOsvAdvisory('GHSA-old-1', '2024-01-01');
    assert.equal(cached?.summary, 'pre-upgrade');

    const db = await new Promise((resolve, reject) => {
      const req = indexedDB.open(DB_NAME);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
    try {
      assert.equal(db.version, 4);
      const indexes = Array.from(db.transaction('osv_cache').objectStore('osv_cache').indexNames);
      assert.deepEqual(indexes.sort(), ['by_cachedAt', 'by_id']);
      assert.equal(db.objectStoreNames.contains('scan_history'), true);
      const historyIndexes = Array.from(
        db.transaction('scan_history').objectStore('scan_history').indexNames
      );
      assert.deepEqual(historyIndexes, ['by_recordedAt']);
    } finally {
      db.close();
    }
  });
});

describe('OSV cache eviction', () => {
  it('replaces superseded copies of the same advisory instead of accumulating them', async () => {
    await putCachedOsvAdvisory({ id: 'GHSA-dup', modified: '2025-01-01', summary: 'v1' });
    await putCachedOsvAdvisory({ id: 'GHSA-dup', modified: '2025-06-01', summary: 'v2' });

    assert.equal(await getCachedOsvAdvisory('GHSA-dup', '2025-01-01'), null);
    assert.equal((await getCachedOsvAdvisory('GHSA-dup', '2025-06-01'))?.summary, 'v2');
  });

  it('evicts the oldest entries once the cap is exceeded and keeps the newest', async () => {
    const before = (await getStorageStats()).osvCachedCount;
    for (let i = 0; i < 6; i++) {
      await putCachedOsvAdvisory({ id: `GHSA-cap-${i}`, modified: '2025-01-01', summary: `n${i}` });
      // distinct cachedAt values so the eviction order is deterministic
      await new Promise((r) => setTimeout(r, 3));
    }
    const total = before + 6;
    const evicted = await pruneOsvCache(3);
    assert.equal(evicted, total - 3);
    assert.equal((await getStorageStats()).osvCachedCount, 3);

    for (const i of [3, 4, 5]) {
      assert.ok(await getCachedOsvAdvisory(`GHSA-cap-${i}`, '2025-01-01'), `newest entry ${i} kept`);
    }
    assert.equal(await getCachedOsvAdvisory('GHSA-cap-0', '2025-01-01'), null);
  });

  it('is a no-op when the cache is within the limit', async () => {
    assert.equal(await pruneOsvCache(10_000), 0);
  });
});

describe('retry policy helpers', () => {
  it('only treats transient statuses as retryable', () => {
    for (const s of [408, 429, 500, 502, 503, 504]) assert.equal(isRetryableStatus(s), true, String(s));
    for (const s of [200, 400, 401, 403, 404, 422]) assert.equal(isRetryableStatus(s), false, String(s));
  });

  it('parses Retry-After as seconds or HTTP date', () => {
    assert.equal(parseRetryAfter('3'), 3000);
    assert.equal(parseRetryAfter(null), null);
    assert.equal(parseRetryAfter('soon'), null);
    const now = Date.parse('2026-01-01T00:00:00Z');
    assert.equal(parseRetryAfter('Thu, 01 Jan 2026 00:00:05 GMT', now), 5000);
    assert.equal(parseRetryAfter('Wed, 31 Dec 2025 23:00:00 GMT', now), 0);
  });

  it('caps exponential backoff and applies jitter', () => {
    assert.equal(computeBackoffDelay(0, 400, 8000, () => 1), 400);
    assert.equal(computeBackoffDelay(3, 400, 8000, () => 1), 3200);
    assert.equal(computeBackoffDelay(10, 400, 8000, () => 1), 8000);
    assert.equal(computeBackoffDelay(5, 400, 8000, () => 0), 0);
  });
});

describe('resilientFetch', () => {
  it('retries a 503 and returns the eventual success', async () => {
    const { fetchImpl, calls } = scripted([res(503), res(503), res(200)]);
    const out = await resilientFetch('https://api.osv.dev/v1/x', {}, { fetchImpl, sleep: noSleep });
    assert.equal(out.status, 200);
    assert.equal(calls.length, 3);
  });

  it('retries a dropped connection (TypeError)', async () => {
    const { fetchImpl, calls } = scripted([new TypeError('Failed to fetch'), res(200)]);
    const out = await resilientFetch('https://api.osv.dev/v1/x', {}, { fetchImpl, sleep: noSleep });
    assert.equal(out.status, 200);
    assert.equal(calls.length, 2);
  });

  it('fails fast on a guard timeout (AbortError) instead of multiplying the wait', async () => {
    const { fetchImpl, calls } = scripted([new DOMException('timed out', 'AbortError'), res(200)]);
    await assert.rejects(
      resilientFetch('https://api.osv.dev/v1/x', {}, { fetchImpl, sleep: noSleep }),
      (err) => err.name === 'AbortError'
    );
    assert.equal(calls.length, 1);
  });

  it('gives up after the retry budget and returns the last response', async () => {
    const { fetchImpl, calls } = scripted([res(502)]);
    const out = await resilientFetch('https://x.test', {}, { fetchImpl, sleep: noSleep, retries: 2 });
    assert.equal(out.status, 502);
    assert.equal(calls.length, 3);
  });

  it('rethrows the last network error once retries are exhausted', async () => {
    const { fetchImpl, calls } = scripted([new TypeError('offline')]);
    await assert.rejects(
      resilientFetch('https://x.test', {}, { fetchImpl, sleep: noSleep, retries: 1 }),
      /offline/
    );
    assert.equal(calls.length, 2);
  });

  it('does not retry permanent client errors', async () => {
    for (const status of [400, 401, 403, 404]) {
      const { fetchImpl, calls } = scripted([res(status)]);
      const out = await resilientFetch('https://x.test', {}, { fetchImpl, sleep: noSleep });
      assert.equal(out.status, status);
      assert.equal(calls.length, 1, `status ${status} must not be retried`);
    }
  });

  it('honours a short Retry-After and returns immediately on a long one', async () => {
    const waits = [];
    const sleep = async (ms) => {
      waits.push(ms);
    };
    const short = scripted([res(429, { 'retry-after': '2' }), res(200)]);
    assert.equal((await resilientFetch('https://x.test', {}, { fetchImpl: short.fetchImpl, sleep })).status, 200);
    assert.deepEqual(waits, [2000]);

    const long = scripted([res(429, { 'retry-after': '3600' }), res(200)]);
    const out = await resilientFetch('https://x.test', {}, { fetchImpl: long.fetchImpl, sleep });
    assert.equal(out.status, 429, 'hour-long rate limit is surfaced, not waited on');
    assert.equal(long.calls.length, 1);
  });

  it('never retries an Air-Gap block (real guard, AIR_GAPPED mode)', async () => {
    setNetworkModeGuard('AIR_GAPPED');
    let attempts = 0;
    const fetchImpl = (input, init) => {
      attempts++;
      return guardedFetch(input, init);
    };
    await assert.rejects(
      resilientFetch('https://api.osv.dev/v1/query', { method: 'POST' }, { fetchImpl, sleep: noSleep }),
      AirGapBlockedError
    );
    assert.equal(attempts, 1);
  });

  it('stops immediately when the caller aborts, including during a backoff wait', async () => {
    const controller = new AbortController();
    const { fetchImpl, calls } = scripted([res(503), res(200)]);
    const pending = resilientFetch(
      'https://x.test',
      { signal: controller.signal },
      { fetchImpl, baseDelayMs: 10_000, random: () => 1 }
    );
    setTimeout(() => controller.abort(), 10);
    await assert.rejects(pending, (err) => err.name === 'AbortError');
    assert.equal(calls.length, 1);

    const aborted = new AbortController();
    aborted.abort();
    const second = scripted([new TypeError('offline'), res(200)]);
    await assert.rejects(
      resilientFetch('https://x.test', { signal: aborted.signal }, { fetchImpl: second.fetchImpl, sleep: noSleep })
    );
    assert.equal(second.calls.length, 1);
  });
});

describe('mapWithConcurrency', () => {
  it('never exceeds the limit and preserves input order', async () => {
    let inFlight = 0;
    let peak = 0;
    const items = Array.from({ length: 20 }, (_, i) => i);
    const out = await mapWithConcurrency(items, 4, async (n) => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((r) => setTimeout(r, (n % 3) * 3));
      inFlight--;
      return n * 2;
    });
    assert.equal(peak, 4);
    assert.deepEqual(
      out.map((r) => r.value),
      items.map((n) => n * 2)
    );
  });

  it('starts the next item as soon as a slot frees up (no chunk stalls)', async () => {
    // Checks the order of events rather than wall-clock times, so timer granularity and
    // slow runners (e.g. with coverage enabled) cannot make it flaky.
    const events = [];
    const delays = [200, 5, 5, 5, 5];
    await mapWithConcurrency(delays, 2, async (ms, i) => {
      events.push(`start ${i}`);
      await new Promise((r) => setTimeout(r, ms));
      events.push(`end ${i}`);
    });
    // With fixed chunks of 2, item 2 would only start after the slow item 0 finished; with a
    // pool it takes the slot item 1 frees, while item 0 is still running.
    assert.ok(
      events.indexOf('start 2') < events.indexOf('end 0'),
      `item 2 waited for the slow item: ${events.join(', ')}`
    );
  });

  it('records rejections like Promise.allSettled', async () => {
    const out = await mapWithConcurrency([1, 2, 3], 2, async (n) => {
      if (n === 2) throw new Error('boom');
      return n;
    });
    assert.deepEqual(
      out.map((r) => r.status),
      ['fulfilled', 'rejected', 'fulfilled']
    );
  });

  it('stops starting work and throws AbortError once aborted', async () => {
    const controller = new AbortController();
    let ran = 0;
    await assert.rejects(
      mapWithConcurrency(
        Array.from({ length: 10 }, (_, i) => i),
        1,
        async () => {
          ran++;
          if (ran === 2) controller.abort();
        },
        { signal: controller.signal }
      ),
      (err) => err.name === 'AbortError'
    );
    assert.equal(ran, 2);
  });

  it('handles an empty list', async () => {
    assert.deepEqual(await mapWithConcurrency([], 5, async () => 1), []);
  });
});
