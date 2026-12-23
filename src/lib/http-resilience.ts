import { AirGapBlockedError, guardedFetch } from '@/src/lib/network-guard';

/**
 * Network resilience helpers for outbound intelligence requests.
 *
 * `resilientFetch` is a drop-in replacement for `guardedFetch` that retries
 * transient failures (dropped connections, 408/429/5xx) with exponential
 * backoff and full jitter. Every attempt still goes through `guardedFetch`, so
 * Air-Gap enforcement, the host allowlist and the audit log apply to each try.
 *
 * Never retried:
 *   - requests the caller aborted (AbortSignal), and requests that hit guardedFetch's timeout
 *   - requests blocked by Air-Gap / allowlist policy
 *   - non-transient HTTP statuses (400, 401, 403, 404, ...), which are returned as-is
 */

export interface RetryOptions {
  /** Additional attempts after the first one. Default 2 (3 attempts total). */
  readonly retries?: number;
  /** Base delay for exponential backoff, in ms. Default 400. */
  readonly baseDelayMs?: number;
  /** Upper bound for any single wait, in ms. Default 8000. */
  readonly maxDelayMs?: number;
  /**
   * Longest server-requested `Retry-After` we are willing to honour, in ms.
   * If the server asks for longer (e.g. GitHub's hourly rate-limit reset),
   * the response is returned immediately so the caller can fall back. Default 10000.
   */
  readonly maxRetryAfterMs?: number;
  /** Injection points for tests. */
  readonly fetchImpl?: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;
  readonly sleep?: (ms: number, signal?: AbortSignal | null) => Promise<void>;
  readonly random?: () => number;
  readonly now?: () => number;
}

const RETRYABLE_STATUSES = new Set([408, 429, 500, 502, 503, 504]);

export function isRetryableStatus(status: number): boolean {
  return RETRYABLE_STATUSES.has(status);
}

/**
 * Parses an HTTP `Retry-After` header (delta-seconds or HTTP-date) into ms.
 * Returns null when absent or unparseable.
 */
export function parseRetryAfter(value: string | null | undefined, now: number = Date.now()): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) {
    return Number.parseInt(trimmed, 10) * 1000;
  }
  const date = Date.parse(trimmed);
  if (Number.isNaN(date)) return null;
  return Math.max(0, date - now);
}

/** Exponential backoff with full jitter: random value in [0, min(max, base * 2^attempt)]. */
export function computeBackoffDelay(
  attempt: number,
  baseDelayMs: number,
  maxDelayMs: number,
  random: () => number = Math.random
): number {
  const ceiling = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
  return Math.round(random() * ceiling);
}

function abortError(signal?: AbortSignal | null): unknown {
  return signal?.reason ?? new DOMException('Request aborted', 'AbortError');
}

export function abortableSleep(ms: number, signal?: AbortSignal | null): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(abortError(signal));
      return;
    }
    const timer = globalThis.setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      globalThis.clearTimeout(timer);
      reject(abortError(signal));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

function isNonRetryableError(err: unknown, signal?: AbortSignal | null): boolean {
  if (signal?.aborted) return true;
  if (err instanceof AirGapBlockedError) return true;
  // guardedFetch's 12s timeout surfaces as an AbortError. Retrying a request that already
  // waited 12s would turn one slow failure into ~38s, so timeouts fail fast instead.
  if (err instanceof Error && err.name === 'AbortError') return true;
  if (typeof DOMException !== 'undefined' && err instanceof DOMException && err.name === 'AbortError') {
    return true;
  }
  return false;
}

export async function resilientFetch(
  input: RequestInfo | URL,
  init?: RequestInit,
  options: RetryOptions = {}
): Promise<Response> {
  const retries = Math.max(0, options.retries ?? 2);
  const baseDelayMs = options.baseDelayMs ?? 400;
  const maxDelayMs = options.maxDelayMs ?? 8000;
  const maxRetryAfterMs = options.maxRetryAfterMs ?? 10_000;
  const doFetch = options.fetchImpl ?? guardedFetch;
  const sleep = options.sleep ?? abortableSleep;
  const random = options.random ?? Math.random;
  const now = options.now ?? Date.now;
  const signal = init?.signal;

  for (let attempt = 0; ; attempt++) {
    let response: Response;
    try {
      response = await doFetch(input, init);
    } catch (err) {
      // Quick transport failures (e.g. "Failed to fetch" after a dropped connection) are retried.
      if (isNonRetryableError(err, signal) || attempt >= retries) throw err;
      await sleep(computeBackoffDelay(attempt, baseDelayMs, maxDelayMs, random), signal);
      continue;
    }

    if (response.ok || !isRetryableStatus(response.status) || attempt >= retries) {
      return response;
    }

    const retryAfter = parseRetryAfter(response.headers?.get('retry-after'), now());
    if (retryAfter !== null && retryAfter > maxRetryAfterMs) {
      // Server asked us to back off longer than is reasonable inside a UI flow.
      return response;
    }
    const delay =
      retryAfter !== null
        ? Math.min(retryAfter, maxRetryAfterMs)
        : computeBackoffDelay(attempt, baseDelayMs, maxDelayMs, random);

    // Free the connection before waiting; the body of a failed attempt is never read.
    try {
      await response.body?.cancel();
    } catch {
      // ignore
    }
    await sleep(delay, signal);
  }
}

/**
 * Runs `worker` over `items` with at most `limit` in flight, starting the next
 * item as soon as any slot frees up (unlike fixed-size chunks, one slow request
 * no longer stalls the whole batch). Results keep input order and use the same
 * shape as Promise.allSettled. Stops starting new work once `signal` aborts.
 */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  worker: (item: T, index: number) => Promise<R>,
  options: { signal?: AbortSignal | null; onSettled?: (completed: number, total: number) => void } = {}
): Promise<PromiseSettledResult<R>[]> {
  const results: PromiseSettledResult<R>[] = new Array(items.length);
  const poolSize = Math.max(1, Math.min(Math.floor(limit) || 1, items.length));
  let next = 0;
  let completed = 0;

  const runLane = async () => {
    while (next < items.length) {
      if (options.signal?.aborted) return;
      const index = next++;
      try {
        results[index] = { status: 'fulfilled', value: await worker(items[index], index) };
      } catch (reason) {
        results[index] = { status: 'rejected', reason };
      }
      completed++;
      options.onSettled?.(completed, items.length);
    }
  };

  await Promise.all(Array.from({ length: poolSize }, runLane));

  if (options.signal?.aborted) {
    throw abortError(options.signal);
  }
  return results;
}
