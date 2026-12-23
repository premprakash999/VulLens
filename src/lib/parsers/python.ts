/** Python manifests and lockfiles: requirements.txt, pyproject.toml, poetry.lock, uv.lock. */
import { cleanSemver, MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import { tryParseRequirementsWithWasm } from '@/src/lib/wasm-bridge';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 5. requirements.txt parser (delegates to Rust/WASM when loaded)
export function parseRequirementsTxt(
  content: string,
  filename = 'requirements.txt'
): ParsedPackage[] {
  const wasmResult = tryParseRequirementsWithWasm(content, filename);
  if (wasmResult && wasmResult.length > 0) return wasmResult;
  const packages: ParsedPackage[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const line = rawLine.split('#')[0].trim();
    if (!line || line.length > 2000 || line.startsWith('-') || line.startsWith('http')) return;
    const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(==|>=|<=|~=|!=|>|<)\s*([^\s;,]+)/);
    if (!match) return;
    const [, name, op, ver] = match;
    packages.push({
      id: uid('py'),
      ecosystem: 'PyPI',
      name: name.toLowerCase(),
      version: cleanSemver(ver),
      rawVersion: `${op}${ver}`,
      scope: filename.toLowerCase().includes('dev') || filename.toLowerCase().includes('test')
        ? 'dev'
        : 'runtime',
      sourceFile: filename,
      sourceType: 'requirements.txt',
      lineNumber: idx + 1,
    });
  });

  return packages;
}

// 12. Python poetry.lock parser
export function parsePoetryLock(content: string, filename = 'poetry.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  let curName = '';
  let curVersion = '';
  let curDev = false;
  let inPackage = false;

  const flush = () => {
    if (inPackage && curName && curVersion && packages.length < MAX_PARSED_PACKAGES) {
      const normalized = curName.toLowerCase();
      const key = `${normalized}@${curVersion}`;
      if (!seen.has(key)) {
        seen.add(key);
        packages.push({
          id: uid('poe'),
          ecosystem: 'PyPI',
          name: normalized,
          version: cleanSemver(curVersion),
          rawVersion: curVersion,
          scope: curDev ? 'dev' : 'runtime',
          sourceFile: filename,
          sourceType: 'poetry.lock',
        });
      }
    }
    curName = '';
    curVersion = '';
    curDev = false;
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
      continue;
    }
    const lowerLine = line.toLowerCase();
    if (
      (lowerLine.startsWith('category') && lowerLine.includes('"dev"')) ||
      (lowerLine.startsWith('groups') && lowerLine.includes('"dev"'))
    ) {
      curDev = true;
    }
  }
  flush();
  return packages;
}

// 28. uv.lock (Python Astral uv TOML lockfile)
export function parseUvLock(content: string, filename = 'uv.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const blocks = content.split(/^\[\[package\]\]\s*$/m);

  let idx = 0;
  for (let i = 1; i < blocks.length; i++) {
    const block = blocks[i];
    const nameMatch = block.match(/^\s*name\s*=\s*"([^"]+)"/m);
    const verMatch = block.match(/^\s*version\s*=\s*"([^"]+)"/m);
    if (!nameMatch || !verMatch) continue;
    const name = nameMatch[1].trim();
    const version = cleanSemver(verMatch[1]);
    if (!name || !version) continue;
    const key = `${name.toLowerCase()}::${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    packages.push({
      id: `uv-${idx++}-${name}-${version}`,
      ecosystem: 'PyPI',
      name,
      version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'uv.lock',
    });
  }

  return packages;
}

// 29. pyproject.toml (PEP 621 [project] dependencies & [tool.poetry.dependencies])
export function parsePyprojectToml(content: string, filename = 'pyproject.toml'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let section = '';
  let inDepsArray = false;
  let arrayScope: 'runtime' | 'dev' = 'runtime';
  let idx = 0;

  const pushPkg = (name: string, rawVer: string, scope: 'runtime' | 'dev', lineNumber: number) => {
    const cleanName = name.trim();
    if (!cleanName || cleanName.toLowerCase() === 'python') return;
    const version = cleanSemver(rawVer.split(',')[0] || '');
    if (!version || version === '*') return;
    const key = `${cleanName.toLowerCase()}::${version}`;
    if (seen.has(key)) return;
    seen.add(key);
    packages.push({
      id: `pyproj-${idx++}-${cleanName}-${version}`,
      ecosystem: 'PyPI',
      name: cleanName,
      version,
      rawVersion: rawVer.trim(),
      scope,
      sourceFile: filename,
      sourceType: 'pyproject.toml',
      lineNumber,
    });
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/#.*$/, '').trim();
    if (!line) continue;

    const secMatch = line.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim().toLowerCase();
      inDepsArray = false;
      continue;
    }

    if (inDepsArray) {
      for (const m of line.matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:==|>=|<=|~=|!=|>|<)\s*([^"';,\s]+)["']/g)) {
        pushPkg(m[1], m[2], arrayScope, i + 1);
      }
      if (line.includes(']')) {
        inDepsArray = false;
      }
      continue;
    }

    if (
      section === 'project' ||
      section.startsWith('project.optional-dependencies') ||
      section === 'dependency-groups'
    ) {
      if (/^(?:dependencies|dev|test|lint)\s*=\s*\[/i.test(line)) {
        arrayScope =
          section === 'project' && line.toLowerCase().startsWith('dependencies') ? 'runtime' : 'dev';
        for (const m of line.matchAll(/["']([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(?:==|>=|<=|~=|!=|>|<)\s*([^"';,\s]+)["']/g)) {
          pushPkg(m[1], m[2], arrayScope, i + 1);
        }
        if (!line.includes(']')) {
          inDepsArray = true;
        }
        continue;
      }
    }

    if (
      section === 'tool.poetry.dependencies' ||
      section === 'tool.poetry.dev-dependencies' ||
      section.startsWith('tool.poetry.group.')
    ) {
      const scope: 'runtime' | 'dev' =
        section === 'tool.poetry.dependencies' ? 'runtime' : 'dev';
      const simpleMatch = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/);
      if (simpleMatch) {
        pushPkg(simpleMatch[1], simpleMatch[2], scope, i + 1);
        continue;
      }
      const tblMatch = line.match(/^([A-Za-z0-9_.-]+)\s*=\s*\{[^}]*version\s*=\s*["']([^"']+)["']/);
      if (tblMatch) {
        pushPkg(tblMatch[1], tblMatch[2], scope, i + 1);
      }
    }
  }

  return packages;
}
