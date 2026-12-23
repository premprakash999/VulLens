/** JavaScript manifests and lockfiles: package.json, package-lock, pnpm, yarn, bun. */
import {
  cleanSemver,
  MAX_LOCKFILE_DEPTH,
  MAX_PARSED_PACKAGES,
  safeJsonObject,
  stripJsoncCommentsAndTrailingCommas,
  uid,
} from '@/src/lib/parsers/shared';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 3. package.json parser (separates runtime dependencies vs devDependencies)
export function parsePackageJson(content: string, filename = 'package.json'): ParsedPackage[] {
  const parsed = safeJsonObject<{
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
  }>(content, 'package.json');

  const packages: ParsedPackage[] = [];
  const addDeps = (deps: Record<string, string> | undefined, scope: 'runtime' | 'dev') => {
    if (!deps || typeof deps !== 'object') return;
    for (const [name, rawVer] of Object.entries(deps)) {
      if (packages.length >= MAX_PARSED_PACKAGES) break;
      if (typeof rawVer !== 'string' || !rawVer || rawVer.startsWith('workspace:') || rawVer.startsWith('file:')) continue;
      packages.push({
        id: uid('npm'),
        ecosystem: 'npm',
        name,
        version: cleanSemver(rawVer),
        rawVersion: rawVer,
        scope,
        sourceFile: filename,
        sourceType: 'package.json',
      });
    }
  };

  addDeps(parsed.dependencies, 'runtime');
  addDeps(parsed.optionalDependencies, 'runtime');
  addDeps(parsed.devDependencies, 'dev');
  return packages;
}

// 4. package-lock.json parser (v1, v2, v3)
export function parsePackageLockJson(
  content: string,
  filename = 'package-lock.json'
): ParsedPackage[] {
  const parsed = safeJsonObject<{
    lockfileVersion?: number;
    packages?: Record<string, { version?: string; dev?: boolean; name?: string }>;
    dependencies?: Record<
      string,
      { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }
    >;
  }>(content, 'package-lock.json');

  const seen = new Set<string>();
  const packages: ParsedPackage[] = [];

  // Lockfile v2 / v3
  if (parsed.packages && typeof parsed.packages === 'object') {
    for (const [pkgPath, meta] of Object.entries(parsed.packages)) {
      if (packages.length >= MAX_PARSED_PACKAGES) break;
      if (!pkgPath || !meta?.version) continue;
      const parts = pkgPath.split('node_modules/');
      const name = meta.name || parts[parts.length - 1];
      if (!name) continue;
      const key = `${name}@${meta.version}`;
      if (seen.has(key)) continue;
      seen.add(key);

      packages.push({
        id: uid('lock'),
        ecosystem: 'npm',
        name,
        version: cleanSemver(meta.version),
        rawVersion: meta.version,
        scope: meta.dev ? 'dev' : 'runtime',
        sourceFile: filename,
        sourceType: 'package-lock.json',
      });
    }
    return packages;
  }

  // Lockfile v1 recursive tree (depth & count bounded against stack-overflow DoS)
  const walkV1 = (
    deps: Record<string, { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }>,
    depth: number
  ) => {
    if (depth > MAX_LOCKFILE_DEPTH || packages.length >= MAX_PARSED_PACKAGES) return;
    for (const [name, meta] of Object.entries(deps)) {
      if (packages.length >= MAX_PARSED_PACKAGES) break;
      if (meta?.version) {
        const key = `${name}@${meta.version}`;
        if (!seen.has(key)) {
          seen.add(key);
          packages.push({
            id: uid('lock'),
            ecosystem: 'npm',
            name,
            version: cleanSemver(meta.version),
            rawVersion: meta.version,
            scope: meta.dev ? 'dev' : 'runtime',
            sourceFile: filename,
            sourceType: 'package-lock.json',
          });
        }
      }
      if (meta?.dependencies && typeof meta.dependencies === 'object') {
        walkV1(
          meta.dependencies as Record<
            string,
            { version?: string; dev?: boolean; dependencies?: Record<string, unknown> }
          >,
          depth + 1
        );
      }
    }
  };

  if (parsed.dependencies) {
    walkV1(parsed.dependencies, 0);
  }
  return packages;
}

// 13. pnpm-lock.yaml parser (v5 / v6 / v9)
export function parsePnpmLockYaml(content: string, filename = 'pnpm-lock.yaml'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  let inPackagesSection = false;

  for (const rawLine of lines) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    if (rawLine.length > 2000) continue;
    if (/^packages\s*:/.test(rawLine)) {
      inPackagesSection = true;
      continue;
    }
    if (inPackagesSection && /^\S/.test(rawLine) && !rawLine.startsWith('#')) {
      inPackagesSection = false;
      continue;
    }
    if (!inPackagesSection) continue;

    // Only inspect 2-space indented keys (direct children of `packages:`)
    if (!rawLine.startsWith('  ') || rawLine.length <= 2 || rawLine[2] === ' ' || rawLine[2] === '#') {
      continue;
    }

    const trimmedEntry = rawLine.slice(2).trim();
    const colonIdx = trimmedEntry.lastIndexOf(':');
    if (colonIdx <= 0) continue;

    let keyToken = trimmedEntry.slice(0, colonIdx).trim();
    if (
      (keyToken.startsWith("'") && keyToken.endsWith("'")) ||
      (keyToken.startsWith('"') && keyToken.endsWith('"'))
    ) {
      keyToken = keyToken.slice(1, -1);
    }
    if (keyToken.startsWith('/')) {
      keyToken = keyToken.slice(1);
    }
    const rawKey = keyToken.split('(')[0].trim();
    if (!rawKey) continue;

    let name = '';
    let version = '';
    const lastAt = rawKey.lastIndexOf('@');
    if (lastAt > 0) {
      name = rawKey.slice(0, lastAt);
      version = rawKey.slice(lastAt + 1);
    } else {
      const lastSlash = rawKey.lastIndexOf('/');
      if (lastSlash > 0) {
        name = rawKey.slice(0, lastSlash);
        version = rawKey.slice(lastSlash + 1);
      }
    }

    const cleanV = cleanSemver(version.split('_')[0]);
    if (!name || !cleanV || !/^\d/.test(cleanV)) continue;
    const dedupe = `${name}@${cleanV}`;
    if (seen.has(dedupe)) continue;
    seen.add(dedupe);

    packages.push({
      id: uid('pnpm'),
      ecosystem: 'npm',
      name,
      version: cleanV,
      rawVersion: version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'pnpm-lock.yaml',
    });
  }

  return packages;
}

// 14. bun.lock parser (JSONC format with comments & trailing commas)
export function parseBunLock(content: string, filename = 'bun.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const sanitizedJson = stripJsoncCommentsAndTrailingCommas(content);
  const parsed = safeJsonObject<{
    packages?: Record<string, unknown>;
  }>(sanitizedJson, 'bun.lock');
  if (!parsed.packages || typeof parsed.packages !== 'object') return packages;

  for (const [, tuple] of Object.entries(parsed.packages)) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    if (!Array.isArray(tuple) || typeof tuple[0] !== 'string') continue;
    const spec = tuple[0];
    const atIdx = spec.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const name = spec.slice(0, atIdx);
    const version = cleanSemver(spec.slice(atIdx + 1));
    if (!name || !version) continue;
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    packages.push({
      id: uid('bun'),
      ecosystem: 'npm',
      name,
      version,
      rawVersion: spec.slice(atIdx + 1),
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'bun.lock',
    });
  }

  return packages;
}

// 27. Yarn lockfile (yarn.lock v1 Classic & Yarn Berry v2+)
export function parseYarnLock(content: string, filename = 'yarn.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let currentName = '';
  let currentLine = 1;
  let idx = 0;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    // Header entry starts at column 0 and ends with ':'
    if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t') && trimmed.endsWith(':')) {
      const firstSpec = trimmed
        .slice(0, -1)
        .split(',')[0]
        .trim()
        .replace(/^["']|["']$/g, '');
      // Strip Yarn Berry protocol prefix like "@scope/pkg@npm:^1.0.0" or "lodash@npm:^4.17.21"
      const atIdx = firstSpec.startsWith('@')
        ? firstSpec.indexOf('@', 1)
        : firstSpec.indexOf('@');
      currentName = atIdx > 0 ? firstSpec.slice(0, atIdx).trim() : '';
      currentLine = i + 1;
      continue;
    }

    if (currentName) {
      const verMatch = trimmed.match(/^version(?:\s*:\s*|\s+)["']?([^"'\s]+)["']?$/);
      if (verMatch) {
        const version = cleanSemver(verMatch[1]);
        const key = `${currentName.toLowerCase()}::${version}`;
        if (version && !seen.has(key)) {
          seen.add(key);
          packages.push({
            id: `yarn-${idx++}-${currentName}-${version}`,
            ecosystem: 'npm',
            name: currentName,
            version,
            scope: 'runtime',
            sourceFile: filename,
            sourceType: 'yarn.lock',
            lineNumber: currentLine,
          });
        }
        currentName = '';
      }
    }
  }

  return packages;
}
