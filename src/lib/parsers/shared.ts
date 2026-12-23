/** Shared parsing primitives: safe JSON, JSONC cleanup, semver/severity normalisation, limits. */
import { generateSafeId } from '@/src/lib/sanitize';
import type { Ecosystem, Severity } from '@/src/types/vulnlens';

export const MAX_LOCKFILE_DEPTH = 32;

export const MAX_PARSED_PACKAGES = 10_000;

const DANGEROUS_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function uid(prefix: string): string {
  return generateSafeId(prefix);
}

/**
 * Parses untrusted JSON while stripping prototype-pollution keys (`__proto__`,
 * `constructor`, `prototype`).
 */
export function safeJsonParse<T = unknown>(content: string): T {
  return JSON.parse(content, (key, value) => {
    if (DANGEROUS_JSON_KEYS.has(key)) return undefined;
    return value;
  }) as T;
}

export function safeJsonObject<T extends Record<string, unknown>>(
  content: string,
  label: string
): T {
  const parsed = safeJsonParse<unknown>(content);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid ${label}: expected a JSON object.`);
  }
  return parsed as T;
}

/**
 * Single-pass, O(n), string-literal-aware JSONC normalizer that removes
 * `//` line comments, `/* ... *\/` block comments, and trailing commas
 * before `}` or `]` without modifying quoted string contents.
 */
export function stripJsoncCommentsAndTrailingCommas(input: string): string {
  const n = input.length;
  const out: string[] = [];
  let inString = false;
  let i = 0;

  while (i < n) {
    const ch = input[i];

    if (inString) {
      out.push(ch);
      if (ch === '\\' && i + 1 < n) {
        out.push(input[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out.push(ch);
      i += 1;
      continue;
    }

    // Line comment //
    if (ch === '/' && i + 1 < n && input[i + 1] === '/') {
      i += 2;
      while (i < n && input[i] !== '\n' && input[i] !== '\r') i += 1;
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && i + 1 < n && input[i + 1] === '*') {
      i += 2;
      while (i + 1 < n && !(input[i] === '*' && input[i + 1] === '/')) i += 1;
      i = Math.min(n, i + 2);
      continue;
    }

    // Trailing comma before } or ] (skip whitespace and comments ahead)
    if (ch === ',') {
      let j = i + 1;
      while (j < n) {
        const next = input[j];
        if (next === ' ' || next === '\t' || next === '\n' || next === '\r') {
          j += 1;
          continue;
        }
        if (next === '/' && j + 1 < n && input[j + 1] === '/') {
          j += 2;
          while (j < n && input[j] !== '\n' && input[j] !== '\r') j += 1;
          continue;
        }
        if (next === '/' && j + 1 < n && input[j + 1] === '*') {
          j += 2;
          while (j + 1 < n && !(input[j] === '*' && input[j + 1] === '/')) j += 1;
          j = Math.min(n, j + 2);
          continue;
        }
        break;
      }
      if (j < n && (input[j] === '}' || input[j] === ']')) {
        i += 1;
        continue;
      }
    }

    out.push(ch);
    i += 1;
  }

  return out.join('');
}

export function cleanSemver(raw: string): string {
  const trimmed = raw.trim();
  // Strip npm/pip operators: ^, ~, >=, <=, ==, >, <, =, v
  return trimmed.replace(/^[\^~>=<!=\s]+/, '').replace(/^v(?=\d)/i, '').split(/\s+/)[0] || trimmed;
}

export function normalizeSeverity(raw?: string): Severity {
  const upper = (raw || '').toUpperCase().trim();
  if (upper.includes('CRIT') || upper === '1' || upper === '1 - CRITICAL') return 'CRITICAL';
  if (upper.includes('HIGH') || upper === '2' || upper === '2 - HIGH') return 'HIGH';
  if (upper.includes('MED') || upper.includes('MOD') || upper === '3' || upper === '3 - MEDIUM') return 'MEDIUM';
  return 'LOW';
}

export function inferEcosystem(pkgName: string): Ecosystem | undefined {
  if (!pkgName) return undefined;
  if (pkgName.includes(':')) return 'Maven';
  return undefined;
}
