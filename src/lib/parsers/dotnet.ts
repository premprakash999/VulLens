/** .NET manifests: .csproj / Directory.Packages.props PackageReference entries. */
import { cleanSemver, MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import { extractXmlAttr, extractXmlTagText } from '@/src/lib/parsers/xml';
import { assertSafeXmlInput } from '@/src/lib/sanitize';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 20. .NET .csproj / Directory.Packages.props XML parser (NuGet)
export function parseCsprojXml(content: string, filename = 'App.csproj'): ParsedPackage[] {
  assertSafeXmlInput(content);
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const tagRegex = /<(?:PackageReference|PackageVersion)\b([^>]{1,500})>/gi;
  let match: RegExpExecArray | null;

  while ((match = tagRegex.exec(content)) !== null) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const attrs = match[1];
    const name = extractXmlAttr(attrs, 'Include') || extractXmlAttr(attrs, 'Update');
    let version = extractXmlAttr(attrs, 'Version');
    if (!version) {
      const tail = content.slice(match.index, match.index + 400);
      version = extractXmlTagText(tail, 'Version');
    }
    const cleanV = cleanSemver(version);
    if (!name || !cleanV) continue;
    const key = `${name.toLowerCase()}@${cleanV}`;
    if (seen.has(key)) continue;
    seen.add(key);

    packages.push({
      id: uid('nuget'),
      ecosystem: 'NuGet',
      name,
      version: cleanV,
      rawVersion: version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'csproj',
    });
  }

  return packages;
}
