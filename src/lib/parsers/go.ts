/** Go modules: go.mod. */
import { cleanSemver, MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 10. Go go.mod parser
export function parseGoMod(content: string, filename = 'go.mod'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);
  let inRequireBlock = false;

  lines.forEach((rawLine, idx) => {
    if (packages.length >= MAX_PARSED_PACKAGES) return;
    const isIndirect = rawLine.includes('// indirect');
    const line = rawLine.split('//')[0].trim();
    if (!line || line.length > 2000) return;

    if (/^require\s*\($/.test(line)) {
      inRequireBlock = true;
      return;
    }
    if (inRequireBlock && line === ')') {
      inRequireBlock = false;
      return;
    }

    let entry = '';
    if (inRequireBlock) {
      entry = line;
    } else if (line.startsWith('require ')) {
      entry = line.slice('require '.length).trim();
    } else {
      return;
    }

    const parts = entry.split(/\s+/);
    if (parts.length < 2) return;
    const modName = parts[0].replace(/^['"]|['"]$/g, '');
    const rawVer = parts[1];
    if (!modName || !rawVer || !/^v?\d/.test(rawVer)) return;
    const version = cleanSemver(rawVer);
    const key = `${modName}@${version}`;
    if (seen.has(key)) return;
    seen.add(key);

    packages.push({
      id: uid('go'),
      ecosystem: 'Go',
      name: modName,
      version,
      rawVersion: rawVer,
      scope: isIndirect ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'go.mod',
      lineNumber: idx + 1,
    });
  });

  return packages;
}
