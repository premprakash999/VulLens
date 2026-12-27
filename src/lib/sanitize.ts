import { parseAgenticProfileSetting } from '@/src/lib/agentic-detection';
import { parsePolicyConfig } from '@/src/lib/policy-engine';
import type {
  CorrelatedFinding,
  IntelligenceSource,
  NetworkMode,
  RefreshIntervalMinutes,
  ThemeMode,
  TriageNote,
  UserRole,
  WorkspaceSnapshot,
} from '@/src/types/vulnlens';

const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const ALLOWED_ROLES = new Set<UserRole>(['dev', 'architect', 'po', 'manager', 'seceng']);
const ALLOWED_THEMES = new Set<ThemeMode>(['light', 'dark']);
const ALLOWED_SOURCES = new Set<IntelligenceSource>(['UNIFIED', 'GHSA', 'OSV', 'NVD', 'CISA_KEV']);
const ALLOWED_INTERVALS = new Set<RefreshIntervalMinutes>([0, 5, 15, 30]);

export const MAX_LOCAL_FILE_BYTES = 15 * 1024 * 1024; // 15 MB per file
export const MAX_BATCH_UPLOAD_FILES = 25;

/**
 * Generates collision-resistant IDs using Web Crypto (avoids weak Math.random()).
 */
export function generateSafeId(prefix: string): string {
  if (typeof crypto !== 'undefined') {
    if (typeof crypto.randomUUID === 'function') {
      return `${prefix}-${crypto.randomUUID().slice(0, 12)}`;
    }
    if (typeof crypto.getRandomValues === 'function') {
      const bytes = new Uint8Array(6);
      crypto.getRandomValues(bytes);
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
      return `${prefix}-${hex}`;
    }
  }
  return `${prefix}-${Date.now().toString(36)}`;
}

/**
 * Blocks XML DOCTYPE / ENTITY expansion payloads (Billion Laughs / XXE) before DOMParser.
 */
export function assertSafeXmlInput(xml: string): void {
  if (/<!\s*(DOCTYPE|ENTITY)\b/i.test(xml)) {
    throw new Error('Blocked XML input containing DOCTYPE or ENTITY declarations.');
  }
}

/**
 * Strictly validates external URLs from untrusted advisory feeds or imported workspaces.
 * Blocks javascript:, data:, vbscript:, file:, and malformed URLs.
 */
export function sanitizeExternalUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 2048) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

export function sanitizeReferences(
  refs: unknown
): Array<{ type: string; url: string }> {
  if (!Array.isArray(refs)) return [];
  const clean: Array<{ type: string; url: string }> = [];
  for (const item of refs) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const safeUrl = sanitizeExternalUrl(rec.url);
    if (!safeUrl) continue;
    clean.push({
      type: typeof rec.type === 'string' ? rec.type.slice(0, 40) : 'ADVISORY',
      url: safeUrl,
    });
  }
  return clean;
}

const ALLOWED_VEX_JUSTIFICATIONS = new Set([
  'code_not_present',
  'code_not_reachable',
  'requires_configuration',
  'requires_dependency',
  'requires_environment',
  'protected_by_compiler',
  'protected_at_runtime',
  'protected_at_perimeter',
  'protected_by_mitigating_control',
]);

export function sanitizeTriageNotesMap(raw: unknown): Record<string, TriageNote> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const result: Record<string, TriageNote> = {};
  for (const [key, val] of Object.entries(raw as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(key) || !val || typeof val !== 'object') continue;
    const note = val as Record<string, unknown>;
    const safeFindingId =
      typeof note.findingId === 'string' && !FORBIDDEN_KEYS.has(note.findingId)
        ? note.findingId
        : key;
    const vexJust =
      typeof note.vexJustification === 'string' && ALLOWED_VEX_JUSTIFICATIONS.has(note.vexJustification)
        ? (note.vexJustification as TriageNote['vexJustification'])
        : undefined;
    const waiverExp =
      typeof note.waiverExpiresAt === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(note.waiverExpiresAt.trim())
        ? note.waiverExpiresAt.trim()
        : undefined;
    result[key] = {
      findingId: safeFindingId,
      status:
        note.status === 'IN_PROGRESS' ||
        note.status === 'MITIGATED' ||
        note.status === 'ACCEPTED_RISK' ||
        note.status === 'FALSE_POSITIVE'
          ? note.status
          : 'OPEN',
      owner: typeof note.owner === 'string' ? note.owner.slice(0, 120) : undefined,
      note: typeof note.note === 'string' ? note.note.slice(0, 4000) : '',
      vexJustification: vexJust,
      waiverExpiresAt: waiverExp,
      updatedAt:
        typeof note.updatedAt === 'string' ? note.updatedAt : new Date().toISOString(),
    };
  }
  return result;
}

/** Parses JSON while stripping prototype-pollution keys (`__proto__`, `constructor`, `prototype`). */
export function safeJsonParse<T = unknown>(content: string): T {
  return JSON.parse(content, (key, value) => (FORBIDDEN_KEYS.has(key) ? undefined : value)) as T;
}

const MAX_WORKSPACE_DOCUMENTS = 200;

/** Keeps only structurally valid ingested documents (non-empty string id / filename, string rawContent). */
function sanitizeIngestedDocuments(raw: unknown[]): WorkspaceSnapshot['documents'] {
  const out: WorkspaceSnapshot['documents'] = [];
  for (const d of raw) {
    if (out.length >= MAX_WORKSPACE_DOCUMENTS) break;
    if (!d || typeof d !== 'object' || Array.isArray(d)) continue;
    const doc = d as Record<string, unknown>;
    if (
      typeof doc.id !== 'string' ||
      !doc.id ||
      typeof doc.filename !== 'string' ||
      !doc.filename ||
      typeof doc.rawContent !== 'string'
    ) {
      continue;
    }
    out.push(doc as unknown as WorkspaceSnapshot['documents'][number]);
  }
  return out;
}

export function resolveImportedNetworkMode(
  currentMode: NetworkMode,
  importedMode?: NetworkMode
): { readonly nextMode: NetworkMode; readonly preservedAirGap: boolean } {
  const sanitizedImported: NetworkMode =
    importedMode === 'LIVE_OSV' ? 'LIVE_OSV' : 'AIR_GAPPED';
  if (currentMode === 'AIR_GAPPED') {
    return {
      nextMode: 'AIR_GAPPED',
      preservedAirGap: sanitizedImported === 'LIVE_OSV',
    };
  }
  return {
    nextMode: sanitizedImported,
    preservedAirGap: false,
  };
}

export function sanitizeImportedWorkspace(content: string): Partial<WorkspaceSnapshot> {
  if (new Blob([content]).size > MAX_LOCAL_FILE_BYTES) {
    throw new Error('Workspace file exceeds the 15 MB local import limit.');
  }
  const parsed = safeJsonParse(content) as Record<string, unknown>;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.documents)) {
    throw new Error('Invalid VulnLens workspace JSON file.');
  }

  const networkMode: NetworkMode =
    parsed.networkMode === 'LIVE_OSV' ? 'LIVE_OSV' : 'AIR_GAPPED';
  const userRole =
    typeof parsed.userRole === 'string' && ALLOWED_ROLES.has(parsed.userRole as UserRole)
      ? (parsed.userRole as UserRole)
      : undefined;
  const themeMode =
    typeof parsed.themeMode === 'string' && ALLOWED_THEMES.has(parsed.themeMode as ThemeMode)
      ? (parsed.themeMode as ThemeMode)
      : undefined;
  const intelligenceSource =
    typeof parsed.intelligenceSource === 'string' &&
    ALLOWED_SOURCES.has(parsed.intelligenceSource as IntelligenceSource)
      ? (parsed.intelligenceSource as IntelligenceSource)
      : undefined;
  const refreshIntervalMinutes =
    typeof parsed.refreshIntervalMinutes === 'number' &&
    ALLOWED_INTERVALS.has(parsed.refreshIntervalMinutes as RefreshIntervalMinutes)
      ? (parsed.refreshIntervalMinutes as RefreshIntervalMinutes)
      : undefined;
  const alertCvssThreshold =
    typeof parsed.alertCvssThreshold === 'number' &&
    parsed.alertCvssThreshold >= 0 &&
    parsed.alertCvssThreshold <= 10
      ? Number(parsed.alertCvssThreshold.toFixed(1))
      : undefined;

  const rawFindings = Array.isArray(parsed.findings)
    ? (parsed.findings as unknown[]).slice(0, 5_000)
    : [];
  const findings: CorrelatedFinding[] = rawFindings
    .filter((f): f is CorrelatedFinding => Boolean(f) && typeof f === 'object')
    .map((f) => ({
      ...f,
      references: sanitizeReferences(f.references),
    }));

  return {
    networkMode,
    userRole,
    themeMode,
    intelligenceSource,
    refreshIntervalMinutes,
    alertCvssThreshold,
    activeProfileId:
      typeof parsed.activeProfileId === 'string' ? parsed.activeProfileId : undefined,
    customProfiles: Array.isArray(parsed.customProfiles)
      ? (parsed.customProfiles as NonNullable<WorkspaceSnapshot['customProfiles']>).slice(0, 50)
      : undefined,
    policyConfig:
      parsed.policyConfig && typeof parsed.policyConfig === 'object'
        ? parsePolicyConfig(parsed.policyConfig)
        : undefined,
    // Left out of the file: keep this tab's profile. Present but invalid: cleared (null).
    agenticProfile:
      parsed.agenticProfile === undefined ? undefined : parseAgenticProfileSetting(parsed.agenticProfile),
    documents: sanitizeIngestedDocuments(parsed.documents as unknown[]),
    packages: Array.isArray(parsed.packages)
      ? (parsed.packages as WorkspaceSnapshot['packages']).slice(0, 10_000)
      : [],
    vitRecords: Array.isArray(parsed.vitRecords)
      ? (parsed.vitRecords as WorkspaceSnapshot['vitRecords']).slice(0, 10_000)
      : [],
    artifactRecords: Array.isArray(parsed.artifactRecords)
      ? (parsed.artifactRecords as WorkspaceSnapshot['artifactRecords']).slice(0, 10_000)
      : [],
    findings,
    triageNotes: sanitizeTriageNotesMap(parsed.triageNotes),
    customKevCatalog: (parsed.customKevCatalog as WorkspaceSnapshot['customKevCatalog']) || null,
  };
}

const DEFAULT_ERROR_MESSAGE = 'An unexpected client-side error occurred.';
const MAX_ERROR_MESSAGE_LENGTH = 180;

/**
 * Scrubs control chars, token-like secrets, URL query strings, and raw JSON/XML dumps
 * before displaying client-side exception messages in the fallback UI.
 */
export function sanitizeErrorMessage(raw?: string): string {
  if (typeof raw !== 'string') return DEFAULT_ERROR_MESSAGE;
  const cleaned = raw
    .replace(/[\x00-\x1F\x7F]+/g, ' ')
    .replace(/\b(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/-]+=*/gi, '[REDACTED_AUTH]')
    .replace(/\b(?:ghp|gho|ghu|ghs|ghr|github_pat|AIza|sk|pk)_[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_TOKEN]')
    .replace(/(https?:\/\/[^\s?#]+)\?[^\s#]+/gi, '$1?[REDACTED_QUERY]')
    .replace(/[{<][^}>]{60,}[}>]/g, '[REDACTED_PAYLOAD]')
    .replace(/\s+/g, ' ')
    .trim();

  if (!cleaned) return DEFAULT_ERROR_MESSAGE;
  return cleaned.length > MAX_ERROR_MESSAGE_LENGTH
    ? `${cleaned.slice(0, MAX_ERROR_MESSAGE_LENGTH - 3)}...`
    : cleaned;
}
