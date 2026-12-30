/** Rust crates: Cargo.toml and Cargo.lock. */
import { cleanSemver, MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 11. Rust Cargo.lock parser (with transitive dependency chains)
export function parseCargoLock(content: string, filename = 'Cargo.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const depsByName = new Map<string, string[]>();
  const versionByName = new Map<string, string>();
  const referenced = new Set<string>();
  const lines = content.split(/\r?\n/);
  let curName = '';
  let curVersion = '';
  let curDeps: string[] = [];
  let inPackage = false;
  let inDepsArray = false;

  const flush = () => {
    if (inPackage && curName && curVersion && packages.length < MAX_PARSED_PACKAGES) {
      const cleanV = cleanSemver(curVersion);
      const key = `${curName}@${curVersion}`;
      if (!seen.has(key)) {
        seen.add(key);
        versionByName.set(curName, cleanV);
        if (curDeps.length > 0) {
          depsByName.set(curName, curDeps);
          for (const dep of curDeps) referenced.add(dep);
        }
        packages.push({
          id: uid('rs'),
          ecosystem: 'crates.io',
          name: curName,
          version: cleanV,
          rawVersion: curVersion,
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'Cargo.lock',
        });
      }
    }
    curName = '';
    curVersion = '';
    curDeps = [];
    inDepsArray = false;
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
    if (inDepsArray) {
      for (const m of line.matchAll(/"([A-Za-z0-9_-]+)(?:\s+[^"]*)?"/g)) {
        curDeps.push(m[1]);
      }
      if (line.includes(']')) inDepsArray = false;
      continue;
    }
    const nameMatch = line.match(/^name\s*=\s*"([^"]+)"/);
    if (nameMatch) {
      curName = nameMatch[1];
      continue;
    }
    const verMatch = line.match(/^version\s*=\s*"([^"]+)"/);
    if (verMatch) {
      curVersion = verMatch[1];
      continue;
    }
    if (/^dependencies\s*=\s*\[/.test(line)) {
      for (const m of line.matchAll(/"([A-Za-z0-9_-]+)(?:\s+[^"]*)?"/g)) {
        curDeps.push(m[1]);
      }
      if (!line.includes(']')) inDepsArray = true;
    }
  }
  flush();

  // BFS from root crates (crates not referenced by any other crate) to populate introducedBy
  if (depsByName.size > 0) {
    const roots = packages.filter((p) => !referenced.has(p.name)).map((p) => p.name);
    const chainByName = new Map<string, string[]>();
    const visited = new Set<string>(roots);
    const queue: Array<{ name: string; chain: string[] }> = roots.map((r) => {
      const ver = versionByName.get(r);
      return { name: r, chain: [ver ? `${r}@${ver}` : r] };
    });
    let head = 0;
    while (head < queue.length && visited.size < MAX_PARSED_PACKAGES) {
      const cur = queue[head++];
      if (cur.chain.length >= 16) continue;
      for (const child of depsByName.get(cur.name) ?? []) {
        if (visited.has(child)) continue;
        visited.add(child);
        chainByName.set(child, cur.chain);
        const ver = versionByName.get(child);
        queue.push({ name: child, chain: [...cur.chain, ver ? `${child}@${ver}` : child] });
      }
    }
    for (const pkg of packages) {
      const chain = chainByName.get(pkg.name);
      if (chain && chain.length > 0) pkg.introducedBy = chain;
    }
  }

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
