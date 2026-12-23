/** Rust crates: Cargo.toml and Cargo.lock. */
import { cleanSemver, MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 11. Rust Cargo.lock parser
export function parseCargoLock(content: string, filename = 'Cargo.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  let curName = '';
  let curVersion = '';
  let inPackage = false;

  const flush = () => {
    if (inPackage && curName && curVersion && packages.length < MAX_PARSED_PACKAGES) {
      const key = `${curName}@${curVersion}`;
      if (!seen.has(key)) {
        seen.add(key);
        packages.push({
          id: uid('rs'),
          ecosystem: 'crates.io',
          name: curName,
          version: cleanSemver(curVersion),
          rawVersion: curVersion,
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'Cargo.lock',
        });
      }
    }
    curName = '';
    curVersion = '';
  };

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.length > 2000 || line.startsWith('#')) continue;
    if (line === '[[package]]') {
      flush();
      inPackage = true;
      continue;
    }
    if (line.startsWith('[')) {
      flush();
      inPackage = false;
      continue;
    }
    if (!inPackage) continue;
    const nameMatch = line.match(/^name\s*=\s*"([^"]+)"/);
    if (nameMatch) {
      curName = nameMatch[1];
      continue;
    }
    const verMatch = line.match(/^version\s*=\s*"([^"]+)"/);
    if (verMatch) {
      curVersion = verMatch[1];
    }
  }
  flush();
  return packages;
}

// 30. Rust Cargo.toml parser ([dependencies] & [dev-dependencies])
export function parseCargoToml(content: string, filename = 'Cargo.toml'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let section = '';
  let idx = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/#.*$/, '').trim();
    if (!line) continue;

    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim().toLowerCase();
      continue;
    }

    const isRuntime = section === 'dependencies' || section === 'workspace.dependencies';
    const isDev = section === 'dev-dependencies' || section === 'build-dependencies';
    if (!isRuntime && !isDev) continue;

    const simple = line.match(/^([A-Za-z0-9_-]+)\s*=\s*["']([^"']+)["']/);
    const table = line.match(/^([A-Za-z0-9_-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']/);
    const match = simple || table;
    if (!match) continue;

    const name = match[1].trim();
    const rawVersion = match[2].trim();
    const version = cleanSemver(rawVersion);
    if (!name || !version) continue;
    const key = `${name.toLowerCase()}::${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    packages.push({
      id: `cargotoml-${idx++}-${name}-${version}`,
      ecosystem: 'crates.io',
      name,
      version,
      rawVersion,
      scope: isDev ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'Cargo.toml',
      lineNumber: i + 1,
    });
  }

  return packages;
}
