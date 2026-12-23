/**
 * Dedicated Web Worker entry point for non-blocking manifest, lockfile, SBOM,
 * IaC, and scanner report parsing across all 33 built-in formats.
 */
import {
  type ParsedDocumentBundle,
  type ParseResult,
  parseSingleDocument,
} from '@/src/lib/document-service';
import type { SourceFileType } from '@/src/types/vulnlens';

export interface ParseDocumentJobInput {
  readonly filename: string;
  readonly content: string;
  readonly explicitType?: SourceFileType;
}

export interface ParserWorkerRequest {
  readonly id: number;
  readonly inputs: readonly ParseDocumentJobInput[];
}

export type ParserWorkerResponse =
  | {
      readonly id: number;
      readonly ok: true;
      readonly results: Array<ParseResult<ParsedDocumentBundle>>;
    }
  | {
      readonly id: number;
      readonly ok: false;
      readonly error: string;
    };

export function handleParserWorkerMessage(req: ParserWorkerRequest): ParserWorkerResponse {
  if (!req || typeof req.id !== 'number' || !Array.isArray(req.inputs)) {
    return {
      id: typeof req?.id === 'number' ? req.id : -1,
      ok: false,
      error: 'Invalid parser worker request payload.',
    };
  }
  try {
    const results = req.inputs.map((item) =>
      parseSingleDocument(item.filename, item.content, item.explicitType)
    );
    return { id: req.id, ok: true, results };
  } catch (err) {
    return {
      id: req.id,
      ok: false,
      error: err instanceof Error ? err.message : 'Parser worker execution failed.',
    };
  }
}

interface WorkerGlobalLike {
  onmessage: ((event: MessageEvent<ParserWorkerRequest>) => void) | null;
  postMessage: (message: ParserWorkerResponse) => void;
}

// Attach message listener only inside a real DedicatedWorkerGlobalScope (not window or Node).
if (
  typeof self !== 'undefined' &&
  typeof window === 'undefined' &&
  typeof (self as unknown as WorkerGlobalLike).postMessage === 'function'
) {
  const workerScope = self as unknown as WorkerGlobalLike;
  workerScope.onmessage = (event: MessageEvent<ParserWorkerRequest>) => {
    const response = handleParserWorkerMessage(event.data);
    workerScope.postMessage(response);
  };
}
