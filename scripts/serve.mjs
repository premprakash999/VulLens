#!/usr/bin/env node
/**
 * Zero-dependency localhost static server for the VulnLens offline bundle.
 *
 * Usage:
 *   node serve.mjs [dir] [port]
 *
 * Binds strictly to 127.0.0.1 by default (override via HOST env var) and serves
 * full HTTP security headers including frame-ancestors 'none'.
 */
import { createReadStream, realpathSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const MIME_TYPES = {
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.ico': 'image/x-icon',
  '.jpg': 'image/jpeg',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8',
  '.wasm': 'application/wasm',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
};

export const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self' 'unsafe-inline'; style-src-elem 'self'; style-src-attr 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: blob:; connect-src 'self' https://api.osv.dev https://api.deps.dev https://storage.googleapis.com https://services.nvd.nist.gov https://www.cisa.gov https://raw.githubusercontent.com https://api.github.com https://api.first.org; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'Cross-Origin-Opener-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Referrer-Policy': 'no-referrer',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
});

function hasTraversalAttempt(rawUrl) {
  if (typeof rawUrl !== 'string' || rawUrl.includes('\0') || rawUrl.includes('\\')) {
    return true;
  }
  const rawPath = rawUrl.split('?')[0].split('#')[0];
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return true;
  }
  if (decoded.includes('\0') || decoded.includes('\\')) {
    return true;
  }
  const segments = decoded.split('/');
  return segments.some((seg) => seg === '..');
}

export function createStaticRequestHandler(rootDir) {
  const realRoot = realpathSync(resolve(rootDir));

  return (req, res) => {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, SECURITY_HEADERS).end();
      return;
    }

    const rawUrl = req.url || '/';
    if (hasTraversalAttempt(rawUrl)) {
      res.writeHead(403, SECURITY_HEADERS).end();
      return;
    }

    let pathname = '/';
    try {
      pathname = decodeURIComponent(new URL(rawUrl, 'http://127.0.0.1').pathname);
    } catch {
      res.writeHead(400, SECURITY_HEADERS).end();
      return;
    }

    const relativePath = pathname.replace(/^\/+/, '');
    let candidate = resolve(realRoot, relativePath);
    if (candidate !== realRoot && !candidate.startsWith(realRoot + sep)) {
      res.writeHead(403, SECURITY_HEADERS).end();
      return;
    }

    let st = statSync(candidate, { throwIfNoEntry: false });
    if (st?.isDirectory()) {
      candidate = join(candidate, 'index.html');
      st = statSync(candidate, { throwIfNoEntry: false });
    }

    if (!st?.isFile()) {
      // Only fall back to index.html for extensionless SPA routes; return 404 for missing assets.
      if (extname(pathname)) {
        res.writeHead(404, SECURITY_HEADERS).end();
        return;
      }
      candidate = join(realRoot, 'index.html');
      st = statSync(candidate, { throwIfNoEntry: false });
      if (!st?.isFile()) {
        res.writeHead(404, SECURITY_HEADERS).end();
        return;
      }
    }

    let realFile;
    try {
      realFile = realpathSync(candidate);
    } catch {
      res.writeHead(404, SECURITY_HEADERS).end();
      return;
    }
    if (realFile !== realRoot && !realFile.startsWith(realRoot + sep)) {
      res.writeHead(403, SECURITY_HEADERS).end();
      return;
    }

    const ext = extname(realFile).toLowerCase();
    const headers = {
      ...SECURITY_HEADERS,
      'Cache-Control': pathname.startsWith('/assets/')
        ? 'public, max-age=31536000, immutable'
        : 'no-cache',
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
    };

    if (req.method === 'HEAD') {
      res.writeHead(200, headers).end();
      return;
    }
    const stream = createReadStream(realFile);
    stream.once('open', () => {
      if (!res.headersSent) res.writeHead(200, headers);
      stream.pipe(res);
    });
    stream.on('error', () => {
      if (!res.headersSent) {
        res.writeHead(500, SECURITY_HEADERS).end();
      } else {
        res.destroy();
      }
    });
  };
}

export function startStaticServer({ rootDir, port = 8080, host = '127.0.0.1' }) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    return Promise.reject(new RangeError(`Invalid port: ${port} (expected integer 0-65535)`));
  }
  const server = createServer(createStaticRequestHandler(rootDir));
  return new Promise((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(port, host, () => resolvePromise(server));
  });
}

const isCliEntry =
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isCliEntry) {
  const defaultDir = statSync('dist', { throwIfNoEntry: false })?.isDirectory() ? 'dist' : '.';
  const rootDir = resolve(process.argv[2] || defaultDir);
  const rawPort = process.argv[3] || process.env.PORT || '8080';
  const port = Number(rawPort);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    console.error(`Invalid port "${rawPort}" — expected an integer between 0 and 65535.`);
    process.exit(2);
  }
  const host = process.env.HOST || '127.0.0.1';
  startStaticServer({ host, port, rootDir }).then(() => {
    console.log(`VulnLens serving ${rootDir} at http://${host}:${port} (Ctrl+C to stop)`);
  });
}
