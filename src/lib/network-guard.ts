import { generateSafeId } from '@/src/lib/sanitize';
import type { NetworkAuditEntry, NetworkMode } from '@/src/types/vulnlens';

export class AirGapBlockedError extends Error {
  public readonly blockedUrl: string;

  constructor(url: string) {
    super(`Strict Air-Gapped Mode blocked outbound request to ${url}`);
    this.name = 'AirGapBlockedError';
    this.blockedUrl = url;
  }
}

type AuditListener = (entries: NetworkAuditEntry[]) => void;

const DEFAULT_EXTERNAL_TIMEOUT_MS = 12_000;

let currentMode: NetworkMode = 'AIR_GAPPED';
let isInstalled = false;
let originalFetch: typeof window.fetch | null = null;
let auditEntries: NetworkAuditEntry[] = [];
const listeners = new Set<AuditListener>();

function emitAudit() {
  const snapshot = [...auditEntries];
  listeners.forEach((fn) => fn(snapshot));
}

export function recordNetworkAudit(entry: Omit<NetworkAuditEntry, 'id' | 'timestamp'>): void {
  const fullEntry: NetworkAuditEntry = {
    ...entry,
    id: generateSafeId('net'),
    timestamp: new Date().toISOString(),
  };
  auditEntries = [fullEntry, ...auditEntries].slice(0, 150);
  emitAudit();
}

export function getNetworkAuditLog(): NetworkAuditEntry[] {
  return [...auditEntries];
}

export function clearNetworkAuditLog(): void {
  auditEntries = [];
  emitAudit();
}

export function subscribeNetworkAudit(listener: AuditListener): () => void {
  listeners.add(listener);
  listener([...auditEntries]);
  return () => {
    listeners.delete(listener);
  };
}

export function getNetworkMode(): NetworkMode {
  return currentMode;
}

export function setNetworkModeGuard(mode: NetworkMode): void {
  currentMode = mode;
}

function resolveRequestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function isExternalOrigin(urlString: string): boolean {
  try {
    const resolved = new URL(urlString, window.location.origin);
    return resolved.origin !== window.location.origin;
  } catch {
    return true;
  }
}

interface HostValidationResult {
  readonly allowed: boolean;
  readonly isOsvApi: boolean;
  readonly summary: string;
}

function validateAllowedExternalEndpoint(url: string, method: string): HostValidationResult {
  let parsedUrl: URL | null = null;
  try {
    parsedUrl = new URL(url);
  } catch {
    parsedUrl = null;
  }

  const isCleanHttps =
    parsedUrl !== null &&
    parsedUrl.protocol === 'https:' &&
    parsedUrl.port === '' &&
    parsedUrl.username === '' &&
    parsedUrl.password === '';

  if (!isCleanHttps || !parsedUrl) {
    return { allowed: false, isOsvApi: false, summary: '' };
  }

  const lowerRaw = url.toLowerCase();
  const hasPathTraversal =
    lowerRaw.includes('..') ||
    lowerRaw.includes('%2e') ||
    parsedUrl.pathname.toLowerCase().includes('..') ||
    parsedUrl.pathname.toLowerCase().includes('%2e');
  if (hasPathTraversal) {
    return { allowed: false, isOsvApi: false, summary: '' };
  }
  const isGetMethod = method === 'GET';
  const isOsvMethod = method === 'GET' || method === 'POST';

  const isOsvApi =
    isOsvMethod &&
    parsedUrl.hostname === 'api.osv.dev' &&
    parsedUrl.pathname.startsWith('/v1/');
  const isDepsDev =
    isGetMethod &&
    parsedUrl.hostname === 'api.deps.dev' &&
    parsedUrl.pathname.startsWith('/v3/');
  const isOsvGcs =
    isGetMethod &&
    parsedUrl.hostname === 'storage.googleapis.com' &&
    parsedUrl.pathname.startsWith('/osv-vulnerabilities/');
  const isNvdApi =
    isGetMethod &&
    parsedUrl.hostname === 'services.nvd.nist.gov' &&
    parsedUrl.pathname.startsWith('/rest/json/cves/2.0');
  const isCisaKev =
    isGetMethod &&
    ((parsedUrl.hostname === 'www.cisa.gov' &&
      parsedUrl.pathname.startsWith('/sites/default/files/feeds/')) ||
      (parsedUrl.hostname === 'raw.githubusercontent.com' &&
        parsedUrl.pathname.startsWith('/cisagov/kev-data/')));
  const isGhsaApi =
    isGetMethod &&
    parsedUrl.hostname === 'api.github.com' &&
    parsedUrl.pathname.startsWith('/advisories');
  const isGitHubRepoMeta =
    isGetMethod &&
    parsedUrl.hostname === 'api.github.com' &&
    /^\/repos\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/(?:git\/trees|contents)\/[A-Za-z0-9_./%-]+)?$/.test(
      parsedUrl.pathname
    );
  const isGitHubRawManifest =
    isGetMethod &&
    parsedUrl.hostname === 'raw.githubusercontent.com' &&
    /^\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_./%-]+\/.+$/.test(parsedUrl.pathname);
  const isEpssApi =
    isGetMethod &&
    parsedUrl.hostname === 'api.first.org' &&
    parsedUrl.pathname.startsWith('/data/v1/epss');

  if (
    !isOsvApi &&
    !isDepsDev &&
    !isOsvGcs &&
    !isNvdApi &&
    !isCisaKev &&
    !isGhsaApi &&
    !isGitHubRepoMeta &&
    !isGitHubRawManifest &&
    !isEpssApi
  ) {
    return { allowed: false, isOsvApi: false, summary: '' };
  }

  const summary = isOsvApi
    ? method === 'POST'
      ? 'OSV coordinate batch (ecosystem, name, version only — zero source code)'
      : 'Public OSV advisory metadata fetch'
    : isDepsDev
    ? 'Open Source Insights (deps.dev) public package & latest version metadata'
    : isOsvGcs
    ? 'OSV public GCS change-log / advisory JSON feed'
    : isNvdApi
    ? 'NIST NVD 2.0 live CVE feed'
    : isGhsaApi
    ? 'GitHub Advisory Database (GHSA) real-time public advisory feed'
    : isGitHubRepoMeta
    ? 'GitHub public repository manifest tree lookup (read-only)'
    : isGitHubRawManifest
    ? 'GitHub public raw manifest file fetch (read-only)'
    : isEpssApi
    ? 'FIRST.org EPSS live exploit probability lookup'
    : 'CISA KEV official public JSON catalog';

  return { allowed: true, isOsvApi, summary };
}

export async function guardedFetch(
  input: RequestInfo | URL,
  init?: RequestInit
): Promise<Response> {
  const url = resolveRequestUrl(input);
  const method = (init?.method || (input instanceof Request ? input.method : 'GET')).toUpperCase();
  const external = isExternalOrigin(url);

  if (external && currentMode === 'AIR_GAPPED') {
    recordNetworkAudit({
      method,
      url,
      status: 'BLOCKED_AIRGAP',
      payloadSummary: 'Blocked at fetch() layer — Strict Air-Gapped Mode enforced',
      bytesSent: 0,
    });
    throw new AirGapBlockedError(url);
  }

  if (external && currentMode === 'LIVE_OSV') {
    const check = validateAllowedExternalEndpoint(url, method);
    if (!check.allowed) {
      recordNetworkAudit({
        method,
        url,
        status: 'BLOCKED_AIRGAP',
        payloadSummary: 'Blocked non-allowlisted external host by strict zero-telemetry policy',
        bytesSent: 0,
      });
      throw new AirGapBlockedError(url);
    }

    const bodyStr = typeof init?.body === 'string' ? init.body : '';
    recordNetworkAudit({
      method,
      url,
      status: check.isOsvApi ? 'ALLOWED_OSV' : 'ALLOWED_INTEL',
      payloadSummary: check.summary,
      bytesSent: bodyStr ? new Blob([bodyStr]).size : 0,
    });
  }

  const nativeFetch =
    originalFetch ||
    (typeof window !== 'undefined'
      ? window.fetch.bind(window)
      : typeof globalThis.fetch === 'function'
      ? globalThis.fetch.bind(globalThis)
      : null);
  if (!nativeFetch) {
    throw new Error('Original fetch unavailable');
  }

  if (!external) {
    return nativeFetch(input, init);
  }

  // Enforce no-credentials, no-referrer, and request timeout on all outbound intelligence fetches
  const controller = new AbortController();
  const timeoutId = globalThis.setTimeout(() => controller.abort(), DEFAULT_EXTERNAL_TIMEOUT_MS);
  const callerSignal = init?.signal;
  const onCallerAbort = () => controller.abort(callerSignal?.reason);
  if (callerSignal) {
    if (callerSignal.aborted) {
      globalThis.clearTimeout(timeoutId);
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener('abort', onCallerAbort, { once: true });
    }
  }
  try {
    // Defense-in-depth: never allow Authorization headers to be sent to non-GitHub hosts
    let sanitizedHeaders = init?.headers;
    try {
      const targetHost = new URL(url).hostname.toLowerCase();
      const sourceHeaders =
        init?.headers ?? (input instanceof Request ? input.headers : undefined);
      if (targetHost !== 'api.github.com' && sourceHeaders) {
        const hdrs = new Headers(sourceHeaders);
        if (hdrs.has('authorization')) {
          hdrs.delete('authorization');
          sanitizedHeaders = hdrs;
        }
      }
    } catch {
      // Invalid URL already rejected above
    }

    return await nativeFetch(input, {
      ...init,
      headers: sanitizedHeaders,
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      signal: controller.signal,
    });
  } finally {
    globalThis.clearTimeout(timeoutId);
    if (callerSignal) {
      callerSignal.removeEventListener('abort', onCallerAbort);
    }
  }
}

export function installFetchAirGapGuard(): void {
  if (isInstalled || typeof window === 'undefined') return;
  originalFetch = window.fetch.bind(window);
  isInstalled = true;

  // 1. Guard window.fetch
  try {
    const descriptor = Object.getOwnPropertyDescriptor(window, 'fetch');
    if (!descriptor || descriptor.configurable) {
      Object.defineProperty(window, 'fetch', {
        value: guardedFetch,
        writable: true,
        configurable: true,
      });
    } else if (descriptor.writable) {
      window.fetch = guardedFetch;
    }
  } catch {
    // Host sandbox defines window.fetch as a non-configurable getter;
    // all app network calls still route directly through guardedFetch().
  }

  // 2. Guard XMLHttpRequest.prototype.open against Air-Gap / non-allowlisted egress
  try {
    const nativeXhrOpen = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function guardedXhrOpen(
      method: string,
      url: string | URL,
      async?: boolean,
      username?: string | null,
      password?: string | null
    ): void {
      const urlStr = url instanceof URL ? url.toString() : String(url);
      if (isExternalOrigin(urlStr)) {
        const allowed =
          currentMode === 'LIVE_OSV' &&
          validateAllowedExternalEndpoint(urlStr, method.toUpperCase()).allowed;
        if (!allowed) {
          recordNetworkAudit({
            method: method.toUpperCase(),
            url: urlStr,
            status: 'BLOCKED_AIRGAP',
            payloadSummary: 'Blocked outbound XMLHttpRequest at browser layer',
            bytesSent: 0,
          });
          throw new AirGapBlockedError(urlStr);
        }
      }
      return nativeXhrOpen.call(this, method, url, async ?? true, username ?? null, password ?? null);
    };
  } catch {
    // Ignore if XMLHttpRequest is frozen by host environment
  }

  // 3. Guard navigator.sendBeacon against silent telemetry egress
  try {
    if (typeof navigator !== 'undefined' && typeof navigator.sendBeacon === 'function') {
      const nativeBeacon = navigator.sendBeacon.bind(navigator);
      Object.defineProperty(navigator, 'sendBeacon', {
        configurable: true,
        writable: true,
        value: (url: string | URL, data?: BodyInit | null): boolean => {
          const urlStr = url instanceof URL ? url.toString() : String(url);
          if (isExternalOrigin(urlStr)) {
            recordNetworkAudit({
              method: 'BEACON',
              url: urlStr,
              status: 'BLOCKED_AIRGAP',
              payloadSummary: 'Blocked outbound sendBeacon telemetry attempt',
              bytesSent: 0,
            });
            return false;
          }
          return nativeBeacon(url, data);
        },
      });
    }
  } catch {
    // Ignore if navigator.sendBeacon is non-configurable
  }
}
