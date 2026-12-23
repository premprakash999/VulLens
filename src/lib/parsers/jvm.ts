/** Java / JVM manifests: Maven pom.xml and Gradle build scripts. */
import { MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import { extractSimpleXmlValue, extractXmlTagBlocks } from '@/src/lib/parsers/xml';
import { assertSafeXmlInput } from '@/src/lib/sanitize';
import { tryParsePomWithWasm } from '@/src/lib/wasm-bridge';
import type { ParsedPackage } from '@/src/types/vulnlens';

// 1. Maven pom.xml parser with <properties> resolution (delegates to Rust/WASM when loaded)
export function parsePomXml(content: string, filename = 'pom.xml'): ParsedPackage[] {
  assertSafeXmlInput(content);
  const wasmResult = tryParsePomWithWasm(content, filename);
  if (wasmResult && wasmResult.length > 0) return wasmResult;
  if (typeof DOMParser === 'undefined') {
    return parsePomRegexFallback(content, filename);
  }
  const packages: ParsedPackage[] = [];
  try {
    const parser = new DOMParser();
    const doc = parser.parseFromString(content, 'application/xml');
    const parseError = doc.querySelector('parsererror');
    if (parseError) {
      return parsePomRegexFallback(content, filename);
    }

    const props = new Map<string, string>();
    const projectVersion =
      doc.querySelector('project > version')?.textContent?.trim() ||
      doc.querySelector('parent > version')?.textContent?.trim();
    if (projectVersion) {
      props.set('project.version', projectVersion);
      props.set('pom.version', projectVersion);
    }

    const propNodes = doc.querySelectorAll('properties > *');
    propNodes.forEach((node) => {
      if (node.tagName && node.textContent) {
        props.set(node.tagName.trim(), node.textContent.trim());
      }
    });

    const resolveProp = (val: string): { resolved: string; fromProp?: string } => {
      let current = val.trim();
      let fromProp: string | undefined;
      for (let i = 0; i < 4; i++) {
        const match = current.match(/\$\{([^}]+)\}/);
        if (!match) break;
        const key = match[1].trim();
        const mapped = props.get(key);
        if (mapped !== undefined) {
          fromProp = fromProp || `\${${key}}`;
          current = current.replace(match[0], () => mapped);
        } else {
          break;
        }
      }
      return { resolved: current, fromProp };
    };

    const depNodes = doc.querySelectorAll('dependencies > dependency');
    depNodes.forEach((dep) => {
      if (packages.length >= MAX_PARSED_PACKAGES) return;
      const groupId = dep.querySelector('groupId')?.textContent?.trim();
      const artifactId = dep.querySelector('artifactId')?.textContent?.trim();
      const rawVer = dep.querySelector('version')?.textContent?.trim();
      const rawScope = dep.querySelector('scope')?.textContent?.trim().toLowerCase() || 'compile';

      if (!groupId || !artifactId || !rawVer) return;
      const { resolved, fromProp } = resolveProp(rawVer);
      if (!resolved || resolved.includes('${')) return;

      const scope: 'runtime' | 'dev' =
        rawScope === 'test' || rawScope === 'provided' ? 'dev' : 'runtime';

      packages.push({
        id: uid('mvn'),
        ecosystem: 'Maven',
        name: `${groupId}:${artifactId}`,
        version: resolved,
        rawVersion: rawVer,
        scope,
        sourceFile: filename,
        sourceType: 'pom.xml',
        resolvedFromProperty: fromProp,
      });
    });

    if (packages.length === 0 && content.includes('<dependency')) {
      return parsePomRegexFallback(content, filename);
    }
    return packages;
  } catch {
    return parsePomRegexFallback(content, filename);
  }
}

function parsePomRegexFallback(content: string, filename: string): ParsedPackage[] {
  const props = new Map<string, string>();
  const propsBlocks = extractXmlTagBlocks(content, 'properties');
  if (propsBlocks.length > 0) {
    const propRegex = /<([a-zA-Z0-9._-]+)>([^<]+)<\/\1>/g;
    let m: RegExpExecArray | null;
    while ((m = propRegex.exec(propsBlocks[0])) !== null) {
      props.set(m[1].trim(), m[2].trim());
    }
  }

  const packages: ParsedPackage[] = [];
  for (const block of extractXmlTagBlocks(content, 'dependency')) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const g = extractSimpleXmlValue(block, 'groupId');
    const a = extractSimpleXmlValue(block, 'artifactId');
    const vRaw = extractSimpleXmlValue(block, 'version');
    const sc = extractSimpleXmlValue(block, 'scope')?.toLowerCase() || 'compile';
    if (!g || !a || !vRaw) continue;
    let resolved = vRaw;
    let fromProp: string | undefined;
    const pm = vRaw.match(/\$\{([^}]+)\}/);
    const mapped = pm ? props.get(pm[1]) : undefined;
    if (pm && mapped !== undefined) {
      resolved = mapped;
      fromProp = pm[0];
    }
    packages.push({
      id: uid('mvn'),
      ecosystem: 'Maven',
      name: `${g}:${a}`,
      version: resolved,
      rawVersion: vRaw,
      scope: sc === 'test' || sc === 'provided' ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'pom.xml',
      resolvedFromProperty: fromProp,
    });
  }
  return packages;
}

// 2. Gradle build.gradle / build.gradle.kts parser
export function parseBuildGradle(content: string, filename = 'build.gradle'): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const vars = new Map<string, string>();
  const lines = content.split(/\r?\n/);

  // Capture ext / val / def version declarations (anchored line-by-line to avoid ReDoS)
  const varLineRegex = /^(?:(?:val|def)\s+|ext\.)?([a-zA-Z0-9_]+)\s*=\s*['"]([^'"\r\n]+)['"]/;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.length > 2000 || trimmed.startsWith('//') || trimmed.startsWith('*')) {
      continue;
    }
    const vm = trimmed.match(varLineRegex);
    if (vm) {
      vars.set(vm[1], vm[2]);
    }
  }

  const depRegex =
    /\b(implementation|api|runtimeOnly|compileOnly|testImplementation|testRuntimeOnly|annotationProcessor)\s*\(?\s*['"]([^:'"\r\n]+):([^:'"\r\n]+):([^'"\r\n]+)['"]\s*\)?/;

  lines.forEach((line, idx) => {
    if (packages.length >= MAX_PARSED_PACKAGES) return;
    const trimmed = line.trim();
    if (!trimmed || trimmed.length > 2000 || trimmed.startsWith('//') || trimmed.startsWith('*')) return;
    const match = trimmed.match(depRegex);
    if (!match) return;
    const [, config, group, artifact, rawVer] = match;
    let version = rawVer.trim();
    let fromProp: string | undefined;
    const refMatch = version.match(/\$\{?([a-zA-Z0-9_]+)\}?/);
    const mappedVar = refMatch ? vars.get(refMatch[1]) : undefined;
    if (refMatch && mappedVar !== undefined) {
      fromProp = refMatch[0];
      version = version.replace(refMatch[0], () => mappedVar);
    }
    const isDev =
      config.startsWith('test') || config === 'compileOnly' || config === 'annotationProcessor';

    packages.push({
      id: uid('grd'),
      ecosystem: 'Maven',
      name: `${group}:${artifact}`,
      version,
      rawVersion: rawVer,
      scope: isDev ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'build.gradle',
      lineNumber: idx + 1,
      resolvedFromProperty: fromProp,
    });
  });

  return packages;
}
