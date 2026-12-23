/**
 * Formal Parser Plugin Contract & Registry.
 *
 * Centralizes all built-in manifest, lockfile, IaC, SBOM, scanner, and ticket parsers
 * behind a typed plugin interface while allowing downstream embedders/contributors to
 * register custom organization formats with automatic output sanitization.
 */
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  Ecosystem,
  ParsedPackage,
  ServiceNowVitRecord,
  SourceFileType,
} from '@/src/types/vulnlens';

export interface ParserPluginOutput {
  packages?: ParsedPackage[];
  vits?: ServiceNowVitRecord[];
  artifacts?: ArtifactScanRecord[];
  kevCatalog?: CisaKevCatalog;
  summary: string;
}

export interface ParserPlugin {
  readonly id: string;
  readonly fileType: SourceFileType;
  readonly displayName: string;
  /** Optional custom predicate evaluated before built-in filename/content detection. */
  readonly matches?: (filename: string, content: string) => boolean;
  readonly parse: (content: string, filename: string) => ParserPluginOutput;
}

const VALID_ECOSYSTEMS: ReadonlySet<Ecosystem> = new Set<Ecosystem>([
  'Maven',
  'npm',
  'PyPI',
  'Docker',
  'Go',
  'crates.io',
  'NuGet',
  'Packagist',
  'RubyGems',
  'GitHub Actions',
  'Debian',
  'Alpine',
  'Cloud / IaC',
]);

const MAX_PLUGIN_ITEMS = 15_000;

const builtinByType = new Map<SourceFileType, ParserPlugin>();
const customPlugins = new Map<string, ParserPlugin>();

/**
 * Enforces output invariants (bounded counts, safe string lengths, valid ecosystems,
 * null-prototype-safe shallow copies) on parser plugin outputs.
 */
export function sanitizeParserPluginOutput(raw: ParserPluginOutput): ParserPluginOutput {
  const safePackages: ParsedPackage[] = [];
  for (const pkg of (raw.packages ?? []).slice(0, MAX_PLUGIN_ITEMS)) {
    if (!pkg || typeof pkg.name !== 'string' || !pkg.name.trim()) continue;
    if (!VALID_ECOSYSTEMS.has(pkg.ecosystem)) continue;
    safePackages.push({
      ...pkg,
      id: typeof pkg.id === 'string' && pkg.id ? pkg.id.slice(0, 260) : `pkg-${safePackages.length}`,
      name: pkg.name.trim().slice(0, 260),
      version: typeof pkg.version === 'string' ? pkg.version.slice(0, 128) : 'unknown',
      scope: pkg.scope === 'dev' ? 'dev' : 'runtime',
      sourceFile: typeof pkg.sourceFile === 'string' ? pkg.sourceFile.slice(0, 260) : 'unknown',
    });
  }

  return {
    packages: safePackages,
    vits: (raw.vits ?? []).slice(0, MAX_PLUGIN_ITEMS),
    artifacts: (raw.artifacts ?? []).slice(0, MAX_PLUGIN_ITEMS),
    kevCatalog: raw.kevCatalog,
    summary: typeof raw.summary === 'string' ? raw.summary.slice(0, 300) : 'Parsed document',
  };
}

export function registerBuiltinParserPlugins(
  strategies: Readonly<Record<SourceFileType, (content: string, filename: string) => ParserPluginOutput>>
): void {
  for (const [fileType, parseFn] of Object.entries(strategies) as [
    SourceFileType,
    (content: string, filename: string) => ParserPluginOutput,
  ][]) {
    builtinByType.set(fileType, {
      id: `builtin:${fileType}`,
      fileType,
      displayName: fileType,
      parse: parseFn,
    });
  }
}

export function registerCustomParserPlugin(plugin: ParserPlugin): void {
  if (!plugin || typeof plugin.id !== 'string' || !plugin.id.trim()) {
    throw new Error('Parser plugin must specify a non-empty id.');
  }
  if (plugin.id.startsWith('builtin:')) {
    throw new Error('Custom parser plugin ids cannot use the reserved "builtin:" prefix.');
  }
  if (typeof plugin.parse !== 'function') {
    throw new Error(`Parser plugin "${plugin.id}" must provide a parse(content, filename) function.`);
  }
  customPlugins.set(plugin.id, plugin);
}

export function unregisterCustomParserPlugin(id: string): boolean {
  return customPlugins.delete(id);
}

export function matchCustomParserPlugin(filename: string, content: string): ParserPlugin | undefined {
  for (const plugin of customPlugins.values()) {
    if (typeof plugin.matches === 'function') {
      try {
        if (plugin.matches(filename, content)) return plugin;
      } catch {
        // Ignore faulty custom matcher predicates so ingestion never crashes
      }
    }
  }
  return undefined;
}

export function getParserPluginForType(fileType: SourceFileType): ParserPlugin | undefined {
  for (const plugin of customPlugins.values()) {
    if (!plugin.matches && plugin.fileType === fileType) {
      return plugin;
    }
  }
  return builtinByType.get(fileType);
}

export function hasCustomParserPlugins(): boolean {
  return customPlugins.size > 0;
}

export function listRegisteredParserPlugins(): readonly ParserPlugin[] {
  return [...customPlugins.values(), ...builtinByType.values()];
}
