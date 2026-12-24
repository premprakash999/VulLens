/**
 * Finds agentic AI packages in a repo's dependencies and turns them into *suggested* answers for
 * the repo's Agentic AI profile (OWASP AIVSS v1.0). The spec requires a person to confirm each
 * label, so nothing here sets the profile: the panel shows each suggestion with its reason and a
 * "Use suggestion" button.
 */
import {
  AGENTIC_PACKAGE_RULES,
  type AgenticPackageRule,
  type AgenticRole,
} from '@/src/data/agentic-packages';
import { type AgenticProfile, parseAivssVector, toAivssVector } from '@/src/lib/aivss';
import type { AgenticProfileSetting, Ecosystem, ParsedPackage } from '@/src/types/vulnlens';

export interface AgenticComponent {
  readonly name: string;
  readonly ecosystem: Ecosystem;
  readonly role: AgenticRole;
  readonly scope: ParsedPackage['scope'];
  readonly sourceFile: string;
}

export interface AgenticSuggestion<K extends keyof AgenticProfile = keyof AgenticProfile> {
  readonly metric: K;
  readonly value: AgenticProfile[K];
  readonly reason: string;
  /** The packages that led to the suggestion. */
  readonly packages: readonly string[];
}

export interface AgenticDetection {
  readonly components: readonly AgenticComponent[];
  readonly suggestions: Partial<{ readonly [K in keyof AgenticProfile]: AgenticSuggestion<K> }>;
}

function normaliseName(ecosystem: Ecosystem, name: string): string {
  const lower = name.trim().toLowerCase();
  return ecosystem === 'PyPI' ? lower.replace(/[-_.]+/g, '-') : lower;
}

function matches(rule: AgenticPackageRule, name: string): boolean {
  if (rule.pattern.endsWith('*')) return name.startsWith(rule.pattern.slice(0, -1));
  if (name === rule.pattern) return true;
  // Go modules can carry a major-version or sub-package path: github.com/x/y/v2.
  return rule.ecosystem === 'Go' && name.startsWith(`${rule.pattern}/`);
}

/** The role of one package, or null when it is not a known agentic AI package. */
export function agenticRoleOf(ecosystem: Ecosystem, name: string): AgenticRole | null {
  const normalised = normaliseName(ecosystem, name);
  for (const rule of AGENTIC_PACKAGE_RULES) {
    if (rule.ecosystem === ecosystem && matches(rule, normalised)) return rule.role;
  }
  return null;
}

function listNames(names: readonly string[]): string {
  const shown = names.slice(0, 3).join(', ');
  return names.length > 3 ? `${shown} and ${names.length - 3} more` : shown;
}

/**
 * Detects agentic AI packages (one entry per ecosystem and name; runtime wins over dev) and
 * suggests profile answers. Dev-only packages are listed but never drive a suggestion, since
 * they do not ship with the app.
 */
export function detectAgenticComponents(packages: readonly ParsedPackage[]): AgenticDetection {
  const byKey = new Map<string, AgenticComponent>();
  for (const pkg of packages) {
    const role = agenticRoleOf(pkg.ecosystem, pkg.name);
    if (!role) continue;
    const key = `${pkg.ecosystem}:${normaliseName(pkg.ecosystem, pkg.name)}`;
    const existing = byKey.get(key);
    if (existing && (existing.scope === 'runtime' || pkg.scope === 'dev')) continue;
    byKey.set(key, { name: pkg.name, ecosystem: pkg.ecosystem, role, scope: pkg.scope, sourceFile: pkg.sourceFile });
  }
  const components = [...byKey.values()].sort(
    (a, b) => a.ecosystem.localeCompare(b.ecosystem) || a.name.localeCompare(b.name)
  );

  const runtime = components.filter((c) => c.scope === 'runtime');
  const named = (...roles: AgenticRole[]) =>
    [...new Set(runtime.filter((c) => roles.includes(c.role)).map((c) => c.name))];

  const suggestions: { -readonly [K in keyof AgenticProfile]?: AgenticSuggestion<K> } = {};

  const llm = named('framework', 'multi-agent', 'model-sdk', 'tools');
  if (llm.length > 0) {
    suggestions.lc = {
      metric: 'lc',
      value: 'I',
      packages: llm,
      reason: `Uses ${listNames(llm)}. Apps built on these usually pass retrieved or user-supplied text to the model. Choose Direct if user text can trigger tool calls with no separate check.`,
    };
  }
  const memory = named('memory');
  if (memory.length > 0) {
    suggestions.cp = {
      metric: 'cp',
      value: 'C',
      packages: memory,
      reason: `Uses ${listNames(memory)}, which keeps content between sessions. Choose Session or None if nothing written by one conversation is read by a later one.`,
    };
  }
  const multiAgent = named('multi-agent');
  if (multiAgent.length > 0) {
    suggestions.ap = {
      metric: 'ap',
      value: 'C',
      packages: multiAgent,
      reason: `Uses ${listNames(multiAgent)}, so agents hand work to each other. Choose Lateral if any of them acts for a different user, tenant or team.`,
    };
  }
  const tools = named('tools');
  if (tools.length > 0) {
    suggestions.es = {
      metric: 'es',
      value: 'W',
      packages: tools,
      reason: `Uses ${listNames(tools)}, which lets the agent connect to tool servers at runtime. Choose Managed if every server is allowlisted and its credentials are constrained.`,
    };
  }

  return { components, suggestions };
}

/**
 * Validates a stored or imported profile setting. Anything that is not an object with a valid
 * AIVSS:1.0 vector becomes null ("not set"), so a bad value can never produce a score.
 */
export function parseAgenticProfileSetting(raw: unknown): AgenticProfileSetting | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const { vector, updatedAt } = raw as Record<string, unknown>;
  if (typeof vector !== 'string' || vector.length > 200) return null;
  const parsed = parseAivssVector(vector);
  if (!parsed.ok) return null;
  const when = typeof updatedAt === 'string' && !Number.isNaN(Date.parse(updatedAt)) ? updatedAt : null;
  return { vector: toAivssVector(parsed.profile), updatedAt: when ?? new Date(0).toISOString() };
}
