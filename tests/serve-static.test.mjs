import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { startStaticServer } from '../scripts/serve.mjs';

function rawRequest(port, method, rawPath) {
  return new Promise((resolvePromise, rejectPromise) => {
    const req = http.request(
      { host: '127.0.0.1', method, path: rawPath, port },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolvePromise({
            body: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
            status: res.statusCode,
          });
        });
      }
    );
    req.on('error', rejectPromise);
    req.end();
  });
}

test('offline static server enforces security headers, SPA routing, 404 assets, and traversal blocks', async (t) => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'vulnlens-serve-'));
  fs.mkdirSync(path.join(tmpRoot, 'assets'), { recursive: true });
  fs.writeFileSync(path.join(tmpRoot, 'index.html'), '<!doctype html><title>VulnLens</title>');
  fs.writeFileSync(path.join(tmpRoot, 'assets', 'app.js'), 'console.log("ok");');
  fs.writeFileSync(path.join(tmpRoot, 'engine.wasm'), 'wasm');

  const server = await startStaticServer({ host: '127.0.0.1', port: 0, rootDir: tmpRoot });
  t.after(() => {
    server.close();
    fs.rmSync(tmpRoot, { force: true, recursive: true });
  });
  const { port } = server.address();

  const rootRes = await rawRequest(port, 'GET', '/');
  assert.equal(rootRes.status, 200);
  assert.match(rootRes.body, /VulnLens/);
  assert.equal(rootRes.headers['x-frame-options'], 'DENY');
  assert.equal(rootRes.headers['x-content-type-options'], 'nosniff');
  assert.equal(rootRes.headers['referrer-policy'], 'no-referrer');
  assert.match(rootRes.headers['content-security-policy'], /frame-ancestors 'none'/);

  const spaRes = await rawRequest(port, 'GET', '/radar/kev');
  assert.equal(spaRes.status, 200);
  assert.match(spaRes.body, /VulnLens/);

  const wasmRes = await rawRequest(port, 'HEAD', '/engine.wasm');
  assert.equal(wasmRes.status, 200);
  assert.equal(wasmRes.headers['content-type'], 'application/wasm');

  const missingJs = await rawRequest(port, 'GET', '/assets/missing.js');
  assert.equal(missingJs.status, 404);

  const traversalRaw = await rawRequest(port, 'GET', '/../package.json');
  assert.equal(traversalRaw.status, 403);

  const traversalEncoded = await rawRequest(port, 'GET', '/%2e%2e/package.json');
  assert.equal(traversalEncoded.status, 403);

  const postRes = await rawRequest(port, 'POST', '/');
  assert.equal(postRes.status, 405);
});
