/** PHP Composer: composer.lock. */
import { cleanSemver, safeJsonParse } from '@/src/lib/parsers/shared';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 31. PHP composer.lock parser (Packagist)
export function parseComposerLock(content: string, filename = 'composer.lock'): ParsedPackage[] {
  const parsed = safeJsonParse<Record<string, unknown>>(content);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];

  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  let idx = 0;

  const extractList = (list: unknown, scope: 'runtime' | 'dev') => {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const rec = item as Record<string, unknown>;
      const name = typeof rec.name === 'string' ? rec.name.trim() : '';
      const rawVer = typeof rec.version === 'string' ? rec.version.trim() : '';
      const version = cleanSemver(rawVer);
      if (!name || !version) continue;
      const key = `${name.toLowerCase()}::${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      packages.push({
        id: `composer-${idx++}-${name}-${version}`,
        ecosystem: 'Packagist',
        name,
        version,
        rawVersion: rawVer,
        scope,
        sourceFile: filename,
        sourceType: 'composer.lock',
      });
    }
  };

  extractList(parsed.packages, 'runtime');
  extractList(parsed['packages-dev'], 'dev');
  return packages;
}
