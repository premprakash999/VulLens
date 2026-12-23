/**
 * Asynchronous off-main-thread document parser client with automatic fallback.
 *
 * Dispatches multi-manifest parsing to `parser.worker.ts` in browser environments
 * so large monorepos and SBOMs never freeze the UI thread, while seamlessly falling
 * back to chunked main-thread parsing in Node CLI, restricted `file://` contexts,
 * or sessions with custom main-thread closure plugins.
 */
import {
  type ParsedDocumentBundle,
  type ParseResult,
  parseSingleDocument,
} from '@/src/lib/document-service';
import { hasCustomParserPlugins } from '@/src/lib/parser-registry';
import type {
  ParseDocumentJobInput,
  ParserWorkerRequest,
  ParserWorkerResponse,
} from '@/src/lib/parser.worker';

export type { ParseDocumentJobInput } from '@/src/lib/parser.worker';

export interface WorkerLike {
  onmessage: ((event: { data: ParserWorkerResponse }) => void) | null;
  onerror: ((event: { message?: string }) => void) | null;
  postMessage: (message: ParserWorkerRequest) => void;
  terminate: () => void;
}

export interface ParseOffMainThreadOptions {
  readonly forceMainThread?: boolean;
  readonly signal?: AbortSignal;
  readonly timeoutMs?: number;
  readonly workerFactory?: () => WorkerLike;
}

interface PendingJob {
  readonly resolve: (results: Array<ParseResult<ParsedDocumentBundle>>) => void;
  readonly reject: (err: Error) => void;
  readonly timer: ReturnType<typeof setTimeout>;
  readonly cleanupAbort?: () => void;
}

const DEFAULT_WORKER_TIMEOUT_MS = 30_000;
const MAIN_THREAD_YIELD_INTERVAL = 4;

let sharedWorker: WorkerLike | null = null;
let sharedWorkerDisabled = false;
let nextRequestId = 1;
const pendingJobs = new Map<number, PendingJob>();

function makeAbortError(): Error {
  const err = new Error('Document parsing aborted.');
  err.name = 'AbortError';
  return err;
}

function rejectAllPendingAndReset(reason: Error, usingShared: boolean): void {
  for (const [id, job] of pendingJobs.entries()) {
    clearTimeout(job.timer);
    job.cleanupAbort?.();
    pendingJobs.delete(id);
    job.reject(reason);
  }
  if (usingShared && sharedWorker) {
    try {
      sharedWorker.terminate();
    } catch {
      // ignore termination errors
    }
    sharedWorker = null;
  }
}

function attachWorkerHandlers(worker: WorkerLike, usingShared: boolean): void {
  worker.onmessage = (event: { data: ParserWorkerResponse }) => {
    const msg = event.data;
    if (!msg || typeof msg.id !== 'number') return;
    const job = pendingJobs.get(msg.id);
    if (!job) return;
    clearTimeout(job.timer);
    job.cleanupAbort?.();
    pendingJobs.delete(msg.id);
    if (msg.ok) {
      job.resolve(msg.results);
    } else {
      job.reject(new Error(msg.error || 'Worker parse failure.'));
    }
  };

  worker.onerror = (event: { message?: string }) => {
    if (usingShared) {
      sharedWorkerDisabled = true;
    }
    rejectAllPendingAndReset(
      new Error(event?.message || 'Parser Web Worker encountered a runtime error.'),
      usingShared
    );
  };
}

function getOrCreateSharedWorker(): WorkerLike | null {
  if (sharedWorker) return sharedWorker;
  if (sharedWorkerDisabled || typeof Worker === 'undefined') return null;
  try {
    const instance = new Worker(new URL('./parser.worker.ts', import.meta.url), {
      type: 'module',
    }) as unknown as WorkerLike;
    attachWorkerHandlers(instance, true);
    sharedWorker = instance;
    return instance;
  } catch {
    sharedWorkerDisabled = true;
    return null;
  }
}

export function terminateParserWorker(): void {
  rejectAllPendingAndReset(new Error('Parser worker terminated.'), true);
  sharedWorkerDisabled = false;
}

async function parseChunkedOnMainThread(
  inputs: readonly ParseDocumentJobInput[],
  signal?: AbortSignal
): Promise<Array<ParseResult<ParsedDocumentBundle>>> {
  const results: Array<ParseResult<ParsedDocumentBundle>> = [];
  for (let i = 0; i < inputs.length; i++) {
    if (signal?.aborted) throw makeAbortError();
    if (i > 0 && i % MAIN_THREAD_YIELD_INTERVAL === 0) {
      await new Promise<void>((r) => setTimeout(r, 0));
      if (signal?.aborted) throw makeAbortError();
    }
    const item = inputs[i];
    results.push(parseSingleDocument(item.filename, item.content, item.explicitType));
  }
  return results;
}

function runOnWorker(
  worker: WorkerLike,
  usingShared: boolean,
  inputs: readonly ParseDocumentJobInput[],
  timeoutMs: number,
  signal?: AbortSignal
): Promise<Array<ParseResult<ParsedDocumentBundle>>> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(makeAbortError());
      return;
    }
    const id = nextRequestId++;
    const onAbort = () => {
      const pending = pendingJobs.get(id);
      if (!pending) return;
      clearTimeout(pending.timer);
      pendingJobs.delete(id);
      reject(makeAbortError());
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }
    const cleanupAbort = signal ? () => signal.removeEventListener('abort', onAbort) : undefined;

    const timer = setTimeout(() => {
      const pending = pendingJobs.get(id);
      if (!pending) return;
      pending.cleanupAbort?.();
      pendingJobs.delete(id);
      if (usingShared && pendingJobs.size === 0 && sharedWorker) {
        try {
          sharedWorker.terminate();
        } catch {
          // ignore
        }
        sharedWorker = null;
      }
      reject(new Error(`Parser worker timed out after ${timeoutMs}ms.`));
    }, timeoutMs);

    pendingJobs.set(id, { resolve, reject, timer, cleanupAbort });

    try {
      worker.postMessage({ id, inputs });
    } catch (err) {
      clearTimeout(timer);
      cleanupAbort?.();
      pendingJobs.delete(id);
      reject(err instanceof Error ? err : new Error('Failed to post message to parser worker.'));
    }
  });
}

export async function parseDocumentsOffMainThread(
  inputs: readonly ParseDocumentJobInput[],
  options?: ParseOffMainThreadOptions
): Promise<Array<ParseResult<ParsedDocumentBundle>>> {
  if (options?.signal?.aborted) {
    throw makeAbortError();
  }
  if (inputs.length === 0) {
    return [];
  }

  const canUseWorker = !options?.forceMainThread && !hasCustomParserPlugins();
  if (canUseWorker) {
    const customWorker = options?.workerFactory ? options.workerFactory() : null;
    if (customWorker) {
      attachWorkerHandlers(customWorker, false);
    }
    const worker = customWorker ?? getOrCreateSharedWorker();
    if (worker) {
      try {
        const res = await runOnWorker(
          worker,
          !customWorker,
          inputs,
          options?.timeoutMs ?? DEFAULT_WORKER_TIMEOUT_MS,
          options?.signal
        );
        if (customWorker) customWorker.terminate();
        return res;
      } catch (err) {
        if (customWorker) customWorker.terminate();
        if (err instanceof Error && err.name === 'AbortError') {
          throw err;
        }
        // Gracefully recover on main thread if the worker could not execute
      }
    }
  }

  return parseChunkedOnMainThread(inputs, options?.signal);
}
