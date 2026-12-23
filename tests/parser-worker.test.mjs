import assert from 'node:assert/strict';
import test from 'node:test';

import {
  registerCustomParserPlugin,
  unregisterCustomParserPlugin,
} from '@/src/lib/parser-registry';
import { handleParserWorkerMessage } from '@/src/lib/parser.worker';
import {
  parseDocumentsOffMainThread,
  terminateParserWorker,
} from '@/src/lib/parser-worker-client';

function createMockWorker({ delayMs = 2, shouldFail = false, hang = false } = {}) {
  const worker = {
    onmessage: null,
    onerror: null,
    terminated: false,
    postMessage(req) {
      if (hang) return;
      setTimeout(() => {
        if (worker.terminated) return;
        if (shouldFail) {
          worker.onerror?.({ message: 'Simulated worker failure' });
          return;
        }
        const res = handleParserWorkerMessage(req);
        worker.onmessage?.({ data: res });
      }, delayMs);
    },
    terminate() {
      worker.terminated = true;
    },
  };
  return worker;
}

test('handleParserWorkerMessage validates payloads and parses multi-format batches', () => {
  const invalid = handleParserWorkerMessage(null);
  assert.equal(invalid.ok, false);

  const valid = handleParserWorkerMessage({
    id: 7,
    inputs: [
      { filename: 'package.json', content: '{"dependencies":{"lodash":"4.17.21"}}' },
      { filename: 'requirements.txt', content: 'urllib3==2.2.3\n' },
    ],
  });
  assert.equal(valid.ok, true);
  if (valid.ok) {
    assert.equal(valid.results.length, 2);
    assert.equal(valid.results[0].ok, true);
    assert.equal(valid.results[1].ok, true);
  }
});

test('parseDocumentsOffMainThread executes via Worker protocol and terminates temporary workers', async () => {
  assert.deepEqual(await parseDocumentsOffMainThread([]), []);

  let createdWorker = null;
  const results = await parseDocumentsOffMainThread(
    [
      { filename: 'package.json', content: '{"dependencies":{"express":"4.21.2"}}' },
      { filename: 'Dockerfile', content: 'FROM alpine:3.20\n' },
    ],
    {
      workerFactory: () => {
        createdWorker = createMockWorker({ delayMs: 5 });
        return createdWorker;
      },
    }
  );

  assert.equal(results.length, 2);
  assert.equal(results[0].ok, true);
  assert.equal(results[1].ok, true);
  assert.equal(createdWorker.terminated, true);
});

test('parseDocumentsOffMainThread gracefully falls back to chunked main-thread parsing on worker failure or timeout', async () => {
  const files = Array.from({ length: 6 }, (_, i) => ({
    filename: `service-${i}/package.json`,
    content: JSON.stringify({ dependencies: { clsx: '2.1.1' } }),
  }));

  const recoveredFromError = await parseDocumentsOffMainThread(files, {
    workerFactory: () => createMockWorker({ shouldFail: true }),
  });
  assert.equal(recoveredFromError.length, 6);
  assert.ok(recoveredFromError.every((r) => r.ok));

  const recoveredFromTimeout = await parseDocumentsOffMainThread(files.slice(0, 2), {
    timeoutMs: 15,
    workerFactory: () => createMockWorker({ hang: true }),
  });
  assert.equal(recoveredFromTimeout.length, 2);
  assert.ok(recoveredFromTimeout.every((r) => r.ok));
});

test('parseDocumentsOffMainThread honors AbortSignal and custom main-thread plugin fallback', async () => {
  const preAborted = new AbortController();
  preAborted.abort();
  await assert.rejects(
    () =>
      parseDocumentsOffMainThread(
        [{ filename: 'package.json', content: '{}' }],
        { signal: preAborted.signal }
      ),
    (err) => err.name === 'AbortError'
  );

  const midAbort = new AbortController();
  setTimeout(() => midAbort.abort(), 5);
  await assert.rejects(
    () =>
      parseDocumentsOffMainThread(
        [{ filename: 'package.json', content: '{}' }],
        {
          signal: midAbort.signal,
          workerFactory: () => createMockWorker({ hang: true }),
        }
      ),
    (err) => err.name === 'AbortError'
  );

  // Custom closure plugin forces main-thread execution instead of cloning into Worker
  let workerUsed = false;
  registerCustomParserPlugin({
    id: 'test:custom-worker-bypass',
    fileType: 'package.json',
    displayName: 'Custom Bypass',
    matches: (name) => name.endsWith('.custom'),
    parse: (_c, filename) => ({
      packages: [
        {
          id: 'p1',
          ecosystem: 'npm',
          name: 'custom-pkg',
          version: '1.0.0',
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'package.json',
        },
      ],
      summary: 'custom',
    }),
  });

  try {
    const customRes = await parseDocumentsOffMainThread(
      [{ filename: 'app.custom', content: 'x' }],
      {
        workerFactory: () => {
          workerUsed = true;
          return createMockWorker();
        },
      }
    );
    assert.equal(workerUsed, false);
    assert.equal(customRes[0].ok, true);
  } finally {
    unregisterCustomParserPlugin('test:custom-worker-bypass');
    terminateParserWorker();
  }
});
