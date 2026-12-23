/** Ruby Bundler: Gemfile.lock. */
import { cleanSemver } from '@/src/lib/parsers/shared';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 32. Ruby Gemfile.lock parser (RubyGems)
export function parseGemfileLock(content: string, filename = 'Gemfile.lock'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let inSpecs = false;
  let idx = 0;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (/^[A-Z][A-Z\s]+$/.test(trimmed)) {
      inSpecs = false;
      continue;
    }
    if (trimmed === 'specs:') {
      inSpecs = true;
      continue;
    }
    if (!inSpecs) continue;

    // Exact 4-space indentation indicates a resolved gem spec: "    rack (2.2.8)"
    const specMatch = raw.match(/^ {4}([A-Za-z0-9_.-]+)\s+\(([^)\s,]+)\)/);
    if (!specMatch) continue;
    const name = specMatch[1].trim();
    const version = cleanSemver(specMatch[2]);
    if (!name || !version) continue;
    const key = `${name.toLowerCase()}::${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    packages.push({
      id: `gem-${idx++}-${name}-${version}`,
      ecosystem: 'RubyGems',
      name,
      version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'Gemfile.lock',
      lineNumber: i + 1,
    });
  }

  return packages;
}
