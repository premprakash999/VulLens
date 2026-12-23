/** CISA Known Exploited Vulnerabilities catalog JSON. */
import { safeJsonObject } from '@/src/lib/parsers/shared';
import type { CisaKevCatalog } from '@/src/types/vulnlens';

// 9. Official CISA KEV JSON parser
export function parseCisaKevJson(content: string): CisaKevCatalog {
  const parsed = safeJsonObject<Partial<CisaKevCatalog>>(content, 'CISA KEV JSON');
  if (!Array.isArray(parsed.vulnerabilities)) {
    throw new Error('Invalid CISA KEV JSON: missing "vulnerabilities" array.');
  }
  return {
    title: parsed.title || 'CISA Catalog of Known Exploited Vulnerabilities',
    catalogVersion: parsed.catalogVersion || new Date().toISOString().slice(0, 10),
    dateReleased: parsed.dateReleased || new Date().toISOString(),
    count: parsed.count ?? parsed.vulnerabilities.length,
    vulnerabilities: parsed.vulnerabilities,
  };
}
