import { assertSafeXmlInput, generateSafeId } from '@/src/lib/sanitize';
import {
  tryParseDockerfileWithWasm,
  tryParsePomWithWasm,
  tryParseRequirementsWithWasm,
} from '@/src/lib/wasm-bridge';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  Ecosystem,
  ParsedPackage,
  ServiceNowVitRecord,
  Severity,
  SourceFileType,
} from '@/src/types/vulnlens';

const MAX_LOCKFILE_DEPTH = 32;
const MAX_PARSED_PACKAGES = 10_000;
const DANGEROUS_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function uid(prefix: string): string {
  return generateSafeId(prefix);
}

/**
 * Parses untrusted JSON while stripping prototype-pollution keys (`__proto__`,
 * `constructor`, `prototype`).
 */
export function safeJsonParse<T = unknown>(content: string): T {
  return JSON.parse(content, (key, value) => {
    if (DANGEROUS_JSON_KEYS.has(key)) return undefined;
    return value;
  }) as T;
}

function safeJsonObject<T extends Record<string, unknown>>(
  content: string,
  label: string
): T {
  const parsed = safeJsonParse<unknown>(content);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid ${label}: expected a JSON object.`);
  }
  return parsed as T;
}

/**
 * Single-pass, O(n), string-literal-aware JSONC normalizer that removes
 * `//` line comments, `/* ... *\/` block comments, and trailing commas
 * before `}` or `]` without modifying quoted string contents.
 */
export function stripJsoncCommentsAndTrailingCommas(input: string): string {
  const n = input.length;
  const out: string[] = [];
  let inString = false;
  let i = 0;

  while (i < n) {
    const ch = input[i];

    if (inString) {
      out.push(ch);
      if (ch === '\\' && i + 1 < n) {
        out.push(input[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      i += 1;
      continue;
    }

    if (ch === '"') {
      inString = true;
      out.push(ch);
      i += 1;
      continue;
    }

    // Line comment //
    if (ch === '/' && i + 1 < n && input[i + 1] === '/') {
      i += 2;
      while (i < n && input[i] !== '\n' && input[i] !== '\r') i += 1;
      continue;
    }

    // Block comment /* ... */
    if (ch === '/' && i + 1 < n && input[i + 1] === '*') {
      i += 2;
      while (i + 1 < n && !(input[i] === '*' && input[i + 1] === '/')) i += 1;
      i = Math.min(n, i + 2);
      continue;
    }

    // Trailing comma before } or ] (skip whitespace and comments ahead)
    if (ch === ',') {
      let j = i + 1;
      while (j < n) {
        const next = input[j];
        if (next === ' ' || next === '\t' || next === '\n' || next === '\r') {
          j += 1;
          continue;
        }
        if (next === '/' && j + 1 < n && input[j + 1] === '/') {
          j += 2;
          while (j < n && input[j] !== '\n' && input[j] !== '\r') j += 1;
          continue;
        }
        if (next === '/' && j + 1 < n && input[j + 1] === '*') {
          j += 2;
          while (j + 1 < n && !(input[j] === '*' && input[j + 1] === '/')) j += 1;
          j = Math.min(n, j + 2);
          continue;
        }
        break;
      }
      if (j < n && (input[j] === '}' || input[j] === ']')) {
        i += 1;
        continue;
      }
    }

    out.push(ch);
    i += 1;
  }

  return out.join('');
}

export function cleanSemver(raw: string): string {
  const trimmed = raw.trim();
  // Strip npm/pip operators: ^, ~, >=, <=, ==, >, <, =, v
  return trimmed.replace(/^[\^~>=<!=\s]+/, '').replace(/^v(?=\d)/i, '').split(/\s+/)[0] || trimmed;
}

export function normalizeSeverity(raw?: string): Severity {
  const upper = (raw || '').toUpperCase().trim();
  if (upper.includes('CRIT') || upper === '1' || upper === '1 - CRITICAL') return 'CRITICAL';
  if (upper.includes('HIGH') || upper === '2' || upper === '2 - HIGH') return 'HIGH';
  if (upper.includes('MED') || upper.includes('MOD') || upper === '3' || upper === '3 - MEDIUM') return 'MEDIUM';
  return 'LOW';
}

export function detectSourceFileType(filename: string, content: string): SourceFileType {
  const lower = filename.toLowerCase();
  const trimmed = content.trim();
  const xmlHead = trimmed.slice(0, 4096).toLowerCase();

  // XML family: CycloneDX XML, OWASP Dependency-Check XML, .NET .csproj, Maven pom.xml
  if (
    lower.endsWith('.csproj') ||
    lower.endsWith('directory.packages.props') ||
    xmlHead.includes('<packagereference')
  ) {
    return 'csproj';
  }
  if (
    (trimmed.startsWith('<?xml') || trimmed.startsWith('<bom') || lower.endsWith('.xml')) &&
    (xmlHead.includes('cyclonedx') || xmlHead.includes('<bom '))
  ) {
    return 'cyclonedx-xml';
  }
  if (
    (trimmed.startsWith('<?xml') || lower.endsWith('.xml')) &&
    (xmlHead.includes('dependency-check') ||
      (xmlHead.includes('<analysis') && xmlHead.includes('<dependencies>')))
  ) {
    return 'owasp-dc-xml';
  }
  if (lower.endsWith('pom.xml') || trimmed.startsWith('<?xml') || trimmed.includes('<project')) {
    return 'pom.xml';
  }
  if (lower.includes('build.gradle')) {
    return 'build.gradle';
  }
  if (lower.endsWith('package-lock.json')) {
    return 'package-lock.json';
  }
  if (lower.endsWith('pnpm-lock.yaml') || lower.endsWith('pnpm-lock.yml')) {
    return 'pnpm-lock.yaml';
  }
  if (lower.endsWith('yarn.lock')) {
    return 'yarn.lock';
  }
  if (lower.endsWith('bun.lock')) {
    return 'bun.lock';
  }
  if (lower.endsWith('package.json')) {
    return 'package.json';
  }
  if (lower.endsWith('go.mod')) {
    return 'go.mod';
  }
  if (lower.endsWith('cargo.lock')) {
    return 'Cargo.lock';
  }
  if (lower.endsWith('cargo.toml')) {
    return 'Cargo.toml';
  }
  if (lower.endsWith('poetry.lock')) {
    return 'poetry.lock';
  }
  if (lower.endsWith('uv.lock')) {
    return 'uv.lock';
  }
  if (lower.endsWith('pyproject.toml')) {
    return 'pyproject.toml';
  }
  if (lower.endsWith('composer.lock')) {
    return 'composer.lock';
  }
  if (lower.endsWith('gemfile.lock')) {
    return 'Gemfile.lock';
  }
  if (
    (lower.includes('.github/workflows/') || lower.includes('workflows/')) &&
    (lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    return 'github-actions';
  }
  if (
    (lower.endsWith('.yml') || lower.endsWith('.yaml')) &&
    /^on:/m.test(content) &&
    /^jobs:/m.test(content) &&
    /\buses:\s*\S+@/.test(content)
  ) {
    return 'github-actions';
  }
  if (lower.includes('requirements') && lower.endsWith('.txt')) {
    return 'requirements.txt';
  }
  if (lower.includes('dockerfile') || /^FROM\s+\S+/im.test(trimmed)) {
    return 'Dockerfile';
  }
  if (lower.endsWith('.sarif') || lower.endsWith('.sarif.json')) {
    return 'sarif';
  }
  if (lower.includes('kev') || lower.includes('known_exploited')) {
    return 'cisa-kev';
  }

  // Inspect JSON payloads
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = safeJsonParse<Record<string, any>>(trimmed);
      if (parsed && parsed.bomFormat === 'CycloneDX') {
        return 'cyclonedx-sbom';
      }
      if (parsed && typeof parsed.spdxVersion === 'string') {
        return 'spdx-sbom';
      }
      if (
        parsed &&
        Array.isArray(parsed.runs) &&
        (String(parsed.version || '').startsWith('2.') ||
          String(parsed.$schema || '').toLowerCase().includes('sarif'))
      ) {
        return 'sarif';
      }
      if (
        parsed &&
        Array.isArray(parsed.Results) &&
        (typeof parsed.SchemaVersion === 'number' || typeof parsed.ArtifactName === 'string')
      ) {
        return 'trivy-json';
      }
      if (
        parsed &&
        Array.isArray(parsed.matches) &&
        (parsed.descriptor?.name === 'grype' ||
          parsed.matches.some((m: Record<string, unknown>) => m?.vulnerability && m?.artifact))
      ) {
        return 'grype-json';
      }
      if (parsed && Array.isArray(parsed.vulnerabilities) && parsed.catalogVersion) {
        return 'cisa-kev';
      }
      if (
        parsed &&
        (parsed.scanner === 'JFrog Xray' ||
          (Array.isArray(parsed.vulnerabilities) &&
            parsed.vulnerabilities.some((v: Record<string, unknown>) => v.components)))
      ) {
        return 'jfrog-xray';
      }
      if (
        parsed &&
        (parsed.scanner === 'Prisma Cloud' ||
          (Array.isArray(parsed.results) &&
            parsed.results.some((r: Record<string, unknown>) => r.vulnerabilities || r.packages)))
      ) {
        return 'prisma-cloud';
      }
      // npm audit --json (v2 or v1)
      if (
        parsed &&
        !Array.isArray(parsed) &&
        (typeof parsed.auditReportVersion === 'number' ||
          (parsed.vulnerabilities &&
            !Array.isArray(parsed.vulnerabilities) &&
            typeof parsed.vulnerabilities === 'object') ||
          (parsed.advisories && typeof parsed.advisories === 'object'))
      ) {
        return 'scanner-json';
      }
      // Snyk CLI JSON or generic scanner JSON ({ findings | alerts | issues | vulnerabilities })
      if (
        parsed &&
        !Array.isArray(parsed) &&
        (Array.isArray(parsed.findings) ||
          Array.isArray(parsed.alerts) ||
          Array.isArray(parsed.issues) ||
          (Array.isArray(parsed.vulnerabilities) &&
            parsed.vulnerabilities.some(
              (v: Record<string, unknown>) => v.packageName || v.identifiers || v.moduleName
            )))
      ) {
        return 'scanner-json';
      }
      if (parsed && !Array.isArray(parsed) && (parsed.lockfileVersion || (parsed.packages && parsed.name))) {
        return 'package-lock.json';
      }
      if (parsed && !Array.isArray(parsed) && (parsed.dependencies || parsed.devDependencies)) {
        return 'package.json';
      }
      if (
        Array.isArray(parsed) ||
        (parsed && Array.isArray(parsed.records)) ||
        (parsed && Array.isArray(parsed.result))
      ) {
        return 'servicenow-vit';
      }
    } catch {
      // Check JSONC bun.lock fallback
      if (/"lockfileVersion"\s*:/.test(trimmed) && /"packages"\s*:\s*\{/.test(trimmed)) {
        return 'bun.lock';
      }
    }
  }

  // Check Go / Cargo / Poetry / pnpm / Container YAML signatures
  if (/^module\s+\S+/m.test(trimmed) && /\bgo\s+\d+\.\d+/m.test(trimmed)) {
    return 'go.mod';
  }
  if (/^lockfileVersion\s*:/m.test(trimmed) && /^packages\s*:/m.test(trimmed)) {
    return 'pnpm-lock.yaml';
  }
  // Check Terraform (.tf / .terraform.lock.hcl) HCL manifests
  const hclHead = trimmed.slice(0, 16_384);
  if (
    lower.endsWith('.tf') ||
    lower.endsWith('.hcl') ||
    lower.includes('terraform.lock') ||
    /^\s*provider\s+"[^"]+"\s*\{/m.test(hclHead) ||
    /\brequired_providers\s*\{/.test(hclHead) ||
    (/^\s*module\s+"[^"]+"\s*\{/m.test(hclHead) && /\bsource\s*=/.test(hclHead))
  ) {
    return 'terraform-hcl';
  }
  if (
    lower.endsWith('.yml') ||
    lower.endsWith('.yaml') ||
    /^\s*-?\s*image\s*:\s*\S+/m.test(hclHead)
  ) {
    return 'container-yaml';
  }
  if (trimmed.includes('[[package]]')) {
    if (
      trimmed.includes('source = "registry+https://github.com/rust-lang/crates.io-index"') ||
      lower.includes('cargo')
    ) {
      return 'Cargo.lock';
    }
    return 'poetry.lock';
  }

  // Check CSV for generic vulnerability / issue-tracker exports (Jira, ServiceNow, Qualys, Wiz, Tenable, etc.)
  const firstLine = trimmed.split(/\r?\n/)[0]?.toLowerCase() || '';
  if (
    lower.endsWith('.csv') ||
    firstLine.includes('vit') ||
    firstLine.includes('cve') ||
    firstLine.includes('severity') ||
    firstLine.includes('configuration item') ||
    firstLine.includes('assignment group') ||
    firstLine.includes('risk rating')
  ) {
    return 'servicenow-vit';
  }

  // Check Gradle DSL syntax (bounded slice with non-overlapping character classes to prevent ReDoS)
  if (
    /(implementation|api|runtimeOnly|testImplementation)\s*\(?\s*['"][^:'"\r\n]+:[^:'"\r\n]+:[^'"\r\n]+['"]/.test(
      trimmed.slice(0, 32_768)
    )
  ) {
    return 'build.gradle';
  }

  return 'requirements.txt';
}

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

function extractXmlTagBlocks(xml: string, tagName: string): string[] {
  const blocks: string[] = [];
  const lower = xml.toLowerCase();
  const openTag = `<${tagName.toLowerCase()}>`;
  const closeTag = `</${tagName.toLowerCase()}>`;
  let cursor = 0;
  while (cursor < lower.length && blocks.length < MAX_PARSED_PACKAGES) {
    const start = lower.indexOf(openTag, cursor);
    if (start === -1) break;
    const bodyStart = start + openTag.length;
    const end = lower.indexOf(closeTag, bodyStart);
    if (end === -1) break;
    blocks.push(xml.slice(bodyStart, end));
    cursor = end + closeTag.length;
  }
  return blocks;
}

function extractSimpleXmlValue(block: string, tagName: string): string | undefined {
  const values = extractXmlTagBlocks(block, tagName);
  if (values.length === 0) return undefined;
  const val = values[0].trim();
  return val.includes('<') ? undefined : val;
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

// 6. Dockerfile parser (delegates to Rust/WASM when loaded)
export function parseDockerfile(content: string, filename = 'Dockerfile'): ParsedPackage[] {
  const wasmResult = tryParseDockerfileWithWasm(content, filename);
  if (wasmResult && wasmResult.length > 0) return wasmResult;
  const packages: ParsedPackage[] = [];
  const args = new Map<string, string>();
  const lines = content.split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) return;

    const argMatch = line.match(/^ARG\s+([A-Za-z0-9_]+)=(.+)$/i);
    if (argMatch) {
      args.set(argMatch[1], argMatch[2].replace(/^['"]|['"]$/g, '').trim());
      return;
    }

    const fromMatch = line.match(
      /^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+([A-Za-z0-9._-]+))?/i
    );
    if (!fromMatch) return;

    let imageRef = fromMatch[1].trim();
    const stageName = fromMatch[2]?.trim();

    // Resolve ${ARG} or $ARG using safe Map lookup (prevents prototype key injection)
    imageRef = imageRef.replace(/\$\{?([A-Za-z0-9_]+)\}?/g, (full, k: string) => args.get(k) ?? full);
    if (imageRef.toLowerCase() === 'scratch') return;

    // Strip digest if present for clean tag parsing
    const [withoutDigest] = imageRef.split('@');
    const lastSlash = withoutDigest.lastIndexOf('/');
    const lastColon = withoutDigest.lastIndexOf(':');
    let imageName = withoutDigest;
    let tag = 'latest';
    if (lastColon > lastSlash) {
      imageName = withoutDigest.slice(0, lastColon);
      tag = withoutDigest.slice(lastColon + 1);
    }

    packages.push({
      id: uid('dkr'),
      ecosystem: 'Docker',
      name: imageName,
      version: tag,
      rawVersion: imageRef,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'Dockerfile',
      lineNumber: idx + 1,
      stageName,
    });
  });

  return packages;
}

// RFC 4180 CSV parser
function parseCsvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field.trim());
      field = '';
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && next === '\n') i++;
      row.push(field.trim());
      if (row.some((cell) => cell.length > 0)) {
        rows.push(row);
      }
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field.trim());
    if (row.some((cell) => cell.length > 0)) rows.push(row);
  }
  return rows;
}

function inferEcosystem(pkgName: string): Ecosystem | undefined {
  if (!pkgName) return undefined;
  if (pkgName.includes(':')) return 'Maven';
  return undefined;
}

// 7. ServiceNow VIT CSV or JSON parser
export function parseServiceNowVit(
  content: string,
  filename = 'servicenow-vit.csv'
): ServiceNowVitRecord[] {
  const trimmed = content.trim();
  const records: ServiceNowVitRecord[] = [];

  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = safeJsonParse<Record<string, unknown> | unknown[]>(trimmed);
    const items: Record<string, unknown>[] = Array.isArray(parsed)
      ? (parsed as Record<string, unknown>[])
      : parsed && typeof parsed === 'object' && Array.isArray(parsed.records)
      ? (parsed.records as Record<string, unknown>[])
      : parsed && typeof parsed === 'object' && Array.isArray(parsed.result)
      ? (parsed.result as Record<string, unknown>[])
      : [];

    items.forEach((item, idx) => {
      const getVal = (...keys: string[]) => {
        for (const k of keys) {
          const found = Object.keys(item).find(
            (ik) => ik.toLowerCase().replace(/[^a-z0-9]/g, '') === k.toLowerCase().replace(/[^a-z0-9]/g, '')
          );
          if (found && item[found] != null) return String(item[found]).trim();
        }
        return '';
      };

      const cveId = getVal(
        'vulnerability',
        'vulnerability_id',
        'cve',
        'cve_id',
        'cveid',
        'advisory',
        'external_id'
      ).toUpperCase();
      const vitNumber =
        getVal('number', 'ticket', 'issue_key', 'vit', 'vit_number', 'id') || `ISSUE-${idx + 1}`;
      const pkg = getVal(
        'package',
        'package_name',
        'pkg_name',
        'component',
        'software',
        'library',
        'dependency',
        'module'
      );
      if (!cveId && !pkg) return;

      records.push({
        id: uid('vit'),
        vitNumber,
        cveId: cveId || 'UNKNOWN-CVE',
        configurationItem:
          getVal('configuration_item', 'cmdb_ci', 'ci', 'repository', 'repo', 'service', 'host', 'asset', 'project') ||
          'Unassigned Asset',
        riskRating: normalizeSeverity(getVal('risk_rating', 'severity', 'priority', 'risk')),
        assignmentGroup:
          getVal('assignment_group', 'group', 'owner_group', 'team', 'owner', 'assignee') ||
          'Unassigned',
        state: getVal('state', 'status') || 'Open',
        packageName: pkg,
        ecosystem: inferEcosystem(pkg),
        detectedVersion: cleanSemver(
          getVal('detected_version', 'installed_version', 'current_version', 'version')
        ),
        fixedVersion:
          cleanSemver(getVal('fixed_version', 'remediation_version', 'patched_version', 'target_version')) ||
          undefined,
        dueDate: getVal('due_date', 'remediation_target', 'sla_due', 'sla') || undefined,
        firstFound: getVal('first_found', 'opened_at', 'detected_at', 'created') || undefined,
        sourceFile: filename,
      });
    });

    return records;
  }

  const rows = parseCsvRows(trimmed);
  if (rows.length < 2) return records;

  const headers = rows[0].map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ''));
  const colIdx = (...candidates: string[]) => {
    for (const c of candidates) {
      const norm = c.toLowerCase().replace(/[^a-z0-9]/g, '');
      const idx = headers.findIndex((h) => h === norm || h.includes(norm));
      if (idx !== -1) return idx;
    }
    return -1;
  };

  const iNum = colIdx('number', 'ticket', 'issuekey', 'vitnumber', 'vit', 'id');
  const iCve = colIdx('vulnerabilityid', 'vulnerability', 'cveid', 'cve', 'advisory');
  const iCi = colIdx('configurationitem', 'cmdbci', 'repository', 'repo', 'service', 'project', 'ci', 'asset', 'host');
  const iRisk = colIdx('riskrating', 'severity', 'risk', 'priority');
  const iGroup = colIdx('assignmentgroup', 'team', 'owner', 'assignee', 'group');
  const iState = colIdx('state', 'status');
  const iPkg = colIdx('packagename', 'pkgname', 'package', 'component', 'library', 'dependency', 'software', 'module');
  const iVer = colIdx('detectedversion', 'installedversion', 'currentversion', 'version');
  const iFix = colIdx('fixedversion', 'patchedversion', 'targetversion', 'remediationversion');
  const iDue = colIdx('duedate', 'remediationtarget', 'sladue', 'sla');
  const iFirst = colIdx('firstfound', 'detectedat', 'opened', 'created');

  for (let r = 1; r < rows.length; r++) {
    if (records.length >= MAX_PARSED_PACKAGES) break;
    const row = rows[r];
    const get = (i: number) => (i >= 0 && i < row.length ? row[i].trim() : '');
    const cveId = get(iCve).toUpperCase();
    const pkg = get(iPkg);
    if (!cveId && !pkg) continue;

    records.push({
      id: uid('vit'),
      vitNumber: get(iNum) || `ROW-${r}`,
      cveId: cveId || 'UNKNOWN-CVE',
      configurationItem: get(iCi) || 'Unassigned Asset',
      riskRating: normalizeSeverity(get(iRisk)),
      assignmentGroup: get(iGroup) || 'Unassigned',
      state: get(iState) || 'Open',
      packageName: pkg,
      ecosystem: inferEcosystem(pkg),
      detectedVersion: cleanSemver(get(iVer)),
      fixedVersion: cleanSemver(get(iFix)) || undefined,
      dueDate: get(iDue) || undefined,
      firstFound: get(iFirst) || undefined,
      sourceFile: filename,
    });
  }

  return records;
}

// 8. JFrog Xray & Prisma Cloud JSON parser
export function parseArtifactScanJson(
  content: string,
  filename = 'artifact-scan.json'
): ArtifactScanRecord[] {
  const parsed = safeJsonObject<Record<string, any>>(content, 'artifact scan JSON');
  const records: ArtifactScanRecord[] = [];

  // JFrog Xray structure
  if (Array.isArray(parsed.vulnerabilities)) {
    const artifactName = String(parsed.artifact || parsed.summary?.artifact || filename);
    for (const vuln of parsed.vulnerabilities) {
      const cveId = String(vuln.cves?.[0]?.cve || vuln.cve || vuln.issue_id || '').toUpperCase();
      const severity = normalizeSeverity(vuln.severity);
      const components = vuln.components as Record<string, { fixed_versions?: string[] }> | undefined;
      if (!components) continue;

      for (const [compKey, compMeta] of Object.entries(components)) {
        // Format examples: gav://org.yaml:snakeyaml:1.33, npm://lodash:4.17.15, pypi://urllib3:2.0.7
        const protoMatch = compKey.match(/^([a-z0-9+.-]+):\/\/(.+)$/i);
        const scheme = protoMatch?.[1]?.toLowerCase() || '';
        const body = protoMatch?.[2] || compKey;

        let ecosystem: Ecosystem = 'Maven';
        let packageName = body;
        let version = '';

        if (scheme === 'gav' || scheme === 'maven') {
          ecosystem = 'Maven';
          const parts = body.split(':');
          if (parts.length >= 3) {
            packageName = `${parts[0]}:${parts[1]}`;
            version = parts[2];
          }
        } else if (scheme === 'npm') {
          ecosystem = 'npm';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon);
            version = body.slice(lastColon + 1);
          }
        } else if (scheme === 'pypi') {
          ecosystem = 'PyPI';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon).toLowerCase();
            version = body.slice(lastColon + 1);
          }
        } else if (scheme === 'docker') {
          ecosystem = 'Docker';
          const lastColon = body.lastIndexOf(':');
          if (lastColon > 0) {
            packageName = body.slice(0, lastColon);
            version = body.slice(lastColon + 1);
          }
        }

        records.push({
          id: uid('art'),
          scanner: 'JFrog Xray',
          artifactName,
          packageName,
          ecosystem,
          detectedVersion: cleanSemver(version),
          cveId: cveId || undefined,
          fixedVersion: compMeta?.fixed_versions?.[0]
            ? cleanSemver(compMeta.fixed_versions[0])
            : undefined,
          severity,
          sourceFile: filename,
        });
      }
    }
    return records;
  }

  // Prisma Cloud Twistcli JSON structure
  if (Array.isArray(parsed.results)) {
    for (const result of parsed.results) {
      const artifactName = String(result.name || result.id || filename);
      const vulns = Array.isArray(result.vulnerabilities) ? result.vulnerabilities : [];
      for (const v of vulns) {
        const pkgType = String(v.packageType || v.type || '').toLowerCase();
        const ecosystem: Ecosystem =
          pkgType.includes('jar') || pkgType.includes('java') || pkgType.includes('maven')
            ? 'Maven'
            : pkgType.includes('node') || pkgType.includes('npm')
            ? 'npm'
            : pkgType.includes('python') || pkgType.includes('pypi')
            ? 'PyPI'
            : 'Docker';

        records.push({
          id: uid('prisma'),
          scanner: 'Prisma Cloud',
          artifactName,
          packageName: String(v.packageName || v.package || 'unknown'),
          ecosystem,
          detectedVersion: cleanSemver(String(v.packageVersion || v.version || '')),
          cveId: v.id ? String(v.id).toUpperCase() : undefined,
          fixedVersion: v.fixedVersion ? cleanSemver(String(v.fixedVersion)) : undefined,
          severity: normalizeSeverity(v.severity),
          baseImage: result.baseImage,
          sourceFile: filename,
        });
      }
    }
  }

  return records;
}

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

// Shared PURL parser (pkg:<type>/<namespace>/<name>@<version>)
function mapPurlTypeToEcosystem(purlType: string): Ecosystem {
  switch (purlType.toLowerCase()) {
    case 'maven':
    case 'gav':
      return 'Maven';
    case 'npm':
      return 'npm';
    case 'pypi':
    case 'pip':
      return 'PyPI';
    case 'golang':
    case 'go':
    case 'gomod':
      return 'Go';
    case 'cargo':
    case 'crates.io':
      return 'crates.io';
    case 'nuget':
    case 'dotnet':
      return 'NuGet';
    case 'docker':
    case 'oci':
      return 'Docker';
    case 'deb':
    case 'debian':
    case 'ubuntu':
      return 'Debian';
    case 'apk':
    case 'alpine':
      return 'Alpine';
    default:
      return 'npm';
  }
}

export function parsePurl(
  purl: string
): { ecosystem: Ecosystem; name: string; version: string } | null {
  if (!purl || !purl.startsWith('pkg:')) return null;
  const noQuery = purl.split('?')[0].split('#')[0];
  const body = noQuery.slice(4);
  const slashIdx = body.indexOf('/');
  if (slashIdx <= 0) return null;
  const rawType = body.slice(0, slashIdx);
  const rest = body.slice(slashIdx + 1);
  const atIdx = rest.lastIndexOf('@');
  const rawNamePart = atIdx > 0 ? rest.slice(0, atIdx) : rest;
  const rawVersion = atIdx > 0 ? rest.slice(atIdx + 1) : '';
  let decodedName = rawNamePart;
  let decodedVer = rawVersion;
  try {
    decodedName = decodeURIComponent(rawNamePart);
    decodedVer = decodeURIComponent(rawVersion);
  } catch {
    // keep raw strings when malformed percent encoding
  }
  const ecosystem = mapPurlTypeToEcosystem(rawType);
  let name = decodedName;
  if (ecosystem === 'Maven') {
    const lastSlash = decodedName.lastIndexOf('/');
    if (lastSlash > 0) {
      name = `${decodedName.slice(0, lastSlash)}:${decodedName.slice(lastSlash + 1)}`;
    }
  }
  if (!name) return null;
  return {
    ecosystem,
    name,
    version: cleanSemver(decodedVer),
  };
}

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

// 15. CycloneDX 1.4/1.5/1.6 SBOM + VEX JSON parser (works 100% offline!)
export function parseCycloneDxSbom(
  content: string,
  filename = 'bom.cdx.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<{
    metadata?: { component?: { name?: string } };
    components?: Array<{
      name?: string;
      group?: string;
      version?: string;
      purl?: string;
      scope?: string;
      type?: string;
      'bom-ref'?: string;
    }>;
    vulnerabilities?: Array<{
      id?: string;
      ratings?: Array<{ severity?: string; score?: number }>;
      affects?: Array<{ ref?: string; versions?: Array<{ version?: string; status?: string }> }>;
      recommendation?: string;
    }>;
  }>(content, 'CycloneDX SBOM');

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const refToPkg = new Map<string, ParsedPackage>();
  const seen = new Set<string>();
  const artifactName = parsed.metadata?.component?.name || filename;

  for (const comp of parsed.components || []) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const purlInfo = comp.purl ? parsePurl(comp.purl) : null;
    const ecosystem: Ecosystem =
      purlInfo?.ecosystem || (comp.type === 'container' ? 'Docker' : 'npm');
    const name =
      purlInfo?.name ||
      (comp.group && comp.name ? `${comp.group}:${comp.name}` : comp.name || '');
    const version = purlInfo?.version || cleanSemver(comp.version || '');
    if (!name || !version) continue;

    const pkg: ParsedPackage = {
      id: uid('cdx'),
      ecosystem,
      name,
      version,
      rawVersion: comp.version || version,
      scope: comp.scope === 'optional' ? 'dev' : 'runtime',
      sourceFile: filename,
      sourceType: 'cyclonedx-sbom',
    };
    const key = `${ecosystem}::${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      packages.push(pkg);
    }
    if (comp['bom-ref']) refToPkg.set(comp['bom-ref'], pkg);
    if (comp.purl) refToPkg.set(comp.purl, pkg);
  }

  for (const vuln of parsed.vulnerabilities || []) {
    if (artifacts.length >= MAX_PARSED_PACKAGES) break;
    const cveId = vuln.id ? String(vuln.id).toUpperCase() : undefined;
    const sevRaw = vuln.ratings?.[0]?.severity;
    const severity = sevRaw ? normalizeSeverity(sevRaw) : 'HIGH';
    const affects = vuln.affects || [];
    for (const aff of affects) {
      const matched = aff.ref ? refToPkg.get(aff.ref) : undefined;
      const fromPurl = !matched && aff.ref ? parsePurl(aff.ref) : null;
      const pkgName = matched?.name || fromPurl?.name || aff.ref || 'unknown-component';
      const eco: Ecosystem = matched?.ecosystem || fromPurl?.ecosystem || 'npm';
      const detectedVer = matched?.version || fromPurl?.version || '';
      const fixedVer = aff.versions?.find((v) => v.status === 'unaffected')?.version;

      artifacts.push({
        id: uid('cdxvex'),
        scanner: 'CycloneDX VEX',
        artifactName,
        packageName: pkgName,
        ecosystem: eco,
        detectedVersion: cleanSemver(detectedVer),
        cveId,
        fixedVersion: fixedVer ? cleanSemver(fixedVer) : undefined,
        severity,
        sourceFile: filename,
      });
    }
  }

  return { packages, artifacts };
}

// 16. SPDX 2.2/2.3 JSON SBOM parser (works 100% offline!)
export function parseSpdxSbom(content: string, filename = 'sbom.spdx.json'): ParsedPackage[] {
  const parsed = safeJsonObject<{
    packages?: Array<{
      name?: string;
      versionInfo?: string;
      externalRefs?: Array<{ referenceType?: string; referenceLocator?: string }>;
    }>;
  }>(content, 'SPDX SBOM');
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();

  for (const pkg of parsed.packages || []) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const purlRef = pkg.externalRefs?.find(
      (r) => r.referenceType?.toLowerCase() === 'purl' && r.referenceLocator
    )?.referenceLocator;
    const purlInfo = purlRef ? parsePurl(purlRef) : null;
    const ecosystem: Ecosystem = purlInfo?.ecosystem || inferEcosystem(pkg.name || '') || 'npm';
    const name = purlInfo?.name || pkg.name || '';
    const version = purlInfo?.version || cleanSemver(pkg.versionInfo || '');
    if (!name || !version) continue;

    const key = `${ecosystem}::${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    packages.push({
      id: uid('spdx'),
      ecosystem,
      name,
      version,
      rawVersion: pkg.versionInfo || version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'spdx-sbom',
    });
  }

  return packages;
}

function mapTrivyTypeToEcosystem(rawType?: string): Ecosystem {
  const t = (rawType || '').toLowerCase();
  if (t.includes('pom') || t.includes('jar') || t.includes('java') || t.includes('gradle')) return 'Maven';
  if (t.includes('npm') || t.includes('yarn') || t.includes('pnpm') || t.includes('node')) return 'npm';
  if (t.includes('pip') || t.includes('python') || t.includes('poetry')) return 'PyPI';
  if (t.includes('go')) return 'Go';
  if (t.includes('cargo') || t.includes('rust')) return 'crates.io';
  if (t.includes('nuget') || t.includes('dotnet')) return 'NuGet';
  if (t.includes('alpine')) return 'Alpine';
  if (t.includes('debian') || t.includes('ubuntu')) return 'Debian';
  return 'npm';
}

// 17. Trivy JSON vulnerability & package report parser (works 100% offline!)
export function parseTrivyJson(
  content: string,
  filename = 'trivy-report.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<{
    ArtifactName?: string;
    Results?: Array<{
      Target?: string;
      Type?: string;
      Packages?: Array<{ Name?: string; Version?: string; Identifier?: { PURL?: string } }>;
      Vulnerabilities?: Array<{
        VulnerabilityID?: string;
        PkgName?: string;
        InstalledVersion?: string;
        FixedVersion?: string;
        Severity?: string;
        PkgIdentifier?: { PURL?: string };
      }>;
    }>;
  }>(content, 'Trivy JSON report');

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPkgs = new Set<string>();
  const artifactName = parsed.ArtifactName || filename;

  for (const res of parsed.Results || []) {
    const fallbackEco = mapTrivyTypeToEcosystem(res.Type);

    for (const p of res.Packages || []) {
      if (packages.length >= MAX_PARSED_PACKAGES) break;
      const purlInfo = p.Identifier?.PURL ? parsePurl(p.Identifier.PURL) : null;
      const eco = purlInfo?.ecosystem || fallbackEco;
      const name = purlInfo?.name || p.Name || '';
      const version = purlInfo?.version || cleanSemver(p.Version || '');
      if (!name || !version) continue;
      const key = `${eco}::${name}@${version}`;
      if (seenPkgs.has(key)) continue;
      seenPkgs.add(key);
      packages.push({
        id: uid('trv'),
        ecosystem: eco,
        name,
        version,
        rawVersion: p.Version || version,
        scope: 'runtime',
        sourceFile: res.Target || filename,
        sourceType: 'trivy-json',
      });
    }

    for (const v of res.Vulnerabilities || []) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      const purlInfo = v.PkgIdentifier?.PURL ? parsePurl(v.PkgIdentifier.PURL) : null;
      const eco = purlInfo?.ecosystem || fallbackEco;
      const name = purlInfo?.name || v.PkgName || '';
      const installed = purlInfo?.version || cleanSemver(v.InstalledVersion || '');
      if (!name) continue;

      if (installed) {
        const key = `${eco}::${name}@${installed}`;
        if (!seenPkgs.has(key) && packages.length < MAX_PARSED_PACKAGES) {
          seenPkgs.add(key);
          packages.push({
            id: uid('trv'),
            ecosystem: eco,
            name,
            version: installed,
            rawVersion: v.InstalledVersion || installed,
            scope: 'runtime',
            sourceFile: res.Target || filename,
            sourceType: 'trivy-json',
          });
        }
      }

      const firstFixed = v.FixedVersion
        ? cleanSemver(v.FixedVersion.split(',')[0].trim())
        : undefined;

      artifacts.push({
        id: uid('trvart'),
        scanner: 'Trivy',
        artifactName: res.Target || artifactName,
        packageName: name,
        ecosystem: eco,
        detectedVersion: installed,
        cveId: v.VulnerabilityID ? v.VulnerabilityID.toUpperCase() : undefined,
        fixedVersion: firstFixed || undefined,
        severity: normalizeSeverity(v.Severity),
        sourceFile: filename,
      });
    }
  }

  return { packages, artifacts };
}

// 18. Anchore Grype JSON vulnerability report parser (works 100% offline!)
export function parseGrypeJson(
  content: string,
  filename = 'grype-report.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<{
    source?: { target?: { userInput?: string } | string };
    matches?: Array<{
      vulnerability?: {
        id?: string;
        severity?: string;
        fix?: { versions?: string[] };
      };
      artifact?: {
        name?: string;
        version?: string;
        type?: string;
        purl?: string;
      };
    }>;
  }>(content, 'Grype JSON report');

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPkgs = new Set<string>();
  const artifactName =
    typeof parsed.source?.target === 'string'
      ? parsed.source.target
      : parsed.source?.target?.userInput || filename;

  for (const m of parsed.matches || []) {
    if (artifacts.length >= MAX_PARSED_PACKAGES) break;
    const art = m.artifact;
    const vuln = m.vulnerability;
    if (!art?.name) continue;
    const purlInfo = art.purl ? parsePurl(art.purl) : null;
    const eco = purlInfo?.ecosystem || mapTrivyTypeToEcosystem(art.type);
    const name = purlInfo?.name || art.name;
    const version = purlInfo?.version || cleanSemver(art.version || '');

    if (version) {
      const key = `${eco}::${name}@${version}`;
      if (!seenPkgs.has(key) && packages.length < MAX_PARSED_PACKAGES) {
        seenPkgs.add(key);
        packages.push({
          id: uid('gry'),
          ecosystem: eco,
          name,
          version,
          rawVersion: art.version || version,
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'grype-json',
        });
      }
    }

    artifacts.push({
      id: uid('gryart'),
      scanner: 'Grype',
      artifactName,
      packageName: name,
      ecosystem: eco,
      detectedVersion: version,
      cveId: vuln?.id ? vuln.id.toUpperCase() : undefined,
      fixedVersion: vuln?.fix?.versions?.[0] ? cleanSemver(vuln.fix.versions[0]) : undefined,
      severity: normalizeSeverity(vuln?.severity),
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}

// 19. SARIF 2.1.0 report parser (CodeQL, Trivy SARIF, Grype SARIF, Snyk, Semgrep — works 100% offline!)
export function parseSarifJson(
  content: string,
  filename = 'results.sarif'
): ArtifactScanRecord[] {
  const parsed = safeJsonObject<{
    runs?: Array<{
      tool?: {
        driver?: {
          name?: string;
          rules?: Array<{
            id?: string;
            shortDescription?: { text?: string };
            properties?: { 'security-severity'?: string; tags?: string[] };
          }>;
        };
      };
      results?: Array<{
        ruleId?: string;
        level?: string;
        message?: { text?: string };
        locations?: Array<{
          physicalLocation?: { artifactLocation?: { uri?: string } };
        }>;
        properties?: {
          packageName?: string;
          packageVersion?: string;
          fixedVersion?: string;
          ecosystem?: string;
        };
      }>;
    }>;
  }>(content, 'SARIF 2.1.0 report');

  const artifacts: ArtifactScanRecord[] = [];

  for (const run of parsed.runs || []) {
    const toolName = run.tool?.driver?.name || 'SARIF';
    const ruleMap = new Map<string, { score?: number }>();
    for (const r of run.tool?.driver?.rules || []) {
      if (!r.id) continue;
      const rawScore = Number.parseFloat(r.properties?.['security-severity'] || '');
      ruleMap.set(r.id, { score: Number.isFinite(rawScore) ? rawScore : undefined });
    }

    for (const res of run.results || []) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      const ruleId = res.ruleId || 'SARIF-FINDING';
      const msg = (res.message?.text || '').slice(0, 500);
      const uri = res.locations?.[0]?.physicalLocation?.artifactLocation?.uri || filename;
      const cveMatch = `${ruleId} ${msg}`.match(/\b(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/i);
      const cveId = cveMatch ? cveMatch[1].toUpperCase() : ruleId;

      const ruleScore = ruleMap.get(ruleId)?.score;
      let severity: Severity = 'MEDIUM';
      if (ruleScore !== undefined) {
        severity = ruleScore >= 9 ? 'CRITICAL' : ruleScore >= 7 ? 'HIGH' : ruleScore >= 4 ? 'MEDIUM' : 'LOW';
      } else if (res.level === 'error') {
        severity = 'HIGH';
      } else if (res.level === 'note') {
        severity = 'LOW';
      }

      const pkgName = res.properties?.packageName || uri;
      const eco: Ecosystem = res.properties?.ecosystem
        ? mapTrivyTypeToEcosystem(res.properties.ecosystem)
        : uri.endsWith('pom.xml') || uri.includes('.java')
        ? 'Maven'
        : uri.endsWith('go.mod') || uri.includes('.go')
        ? 'Go'
        : uri.includes('.py') || uri.includes('requirements')
        ? 'PyPI'
        : uri.includes('Dockerfile')
        ? 'Docker'
        : 'npm';

      artifacts.push({
        id: uid('sarif'),
        scanner: 'SARIF',
        artifactName: `${toolName}: ${uri}`,
        packageName: pkgName,
        ecosystem: eco,
        detectedVersion: cleanSemver(res.properties?.packageVersion || ''),
        cveId,
        fixedVersion: res.properties?.fixedVersion ? cleanSemver(res.properties.fixedVersion) : undefined,
        severity,
        sourceFile: filename,
      });
    }
  }

  return artifacts;
}

// Helper for bounded, linear-time XML tag extraction with strict tag-boundary matching
function findXmlOpenTag(xml: string, tagName: string, fromIndex = 0): number {
  const token = `<${tagName}`;
  let pos = fromIndex;
  while (pos < xml.length) {
    const idx = xml.indexOf(token, pos);
    if (idx === -1) return -1;
    const nextCh = xml[idx + token.length];
    if (
      nextCh === '>' ||
      nextCh === ' ' ||
      nextCh === '\t' ||
      nextCh === '\n' ||
      nextCh === '\r' ||
      nextCh === '/'
    ) {
      return idx;
    }
    pos = idx + token.length;
  }
  return -1;
}

function extractXmlTagText(block: string, tagName: string): string {
  const closeToken = `</${tagName}>`;
  const start = findXmlOpenTag(block, tagName, 0);
  if (start === -1) return '';
  const gt = block.indexOf('>', start + tagName.length + 1);
  if (gt === -1) return '';
  const end = block.indexOf(closeToken, gt + 1);
  if (end === -1) return '';
  return block.slice(gt + 1, end).trim();
}

function extractXmlAttr(tag: string, attrName: string): string {
  const rx = new RegExp(`\\b${attrName}\\s*=\\s*["']([^"']+)["']`, 'i');
  const m = tag.match(rx);
  return m ? m[1].trim() : '';
}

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

// 21. CycloneDX XML SBOM + VEX parser (works 100% offline!)
export function parseCycloneDxXml(
  content: string,
  filename = 'bom.cdx.xml'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  assertSafeXmlInput(content);
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const refMap = new Map<string, ParsedPackage>();
  const seen = new Set<string>();

  let pos = 0;
  while (pos < content.length && packages.length < MAX_PARSED_PACKAGES) {
    const start = findXmlOpenTag(content, 'component', pos);
    if (start === -1) break;
    const end = content.indexOf('</component>', start);
    if (end === -1) break;
    const block = content.slice(start, end + '</component>'.length);
    pos = end + '</component>'.length;

    const openTagEnd = block.indexOf('>');
    const openTag = openTagEnd > 0 ? block.slice(0, openTagEnd) : '';
    const bomRef = extractXmlAttr(openTag, 'bom-ref');
    const purl = extractXmlTagText(block, 'purl');
    const purlInfo = purl ? parsePurl(purl) : null;
    const group = extractXmlTagText(block, 'group');
    const rawName = extractXmlTagText(block, 'name');
    const rawVer = extractXmlTagText(block, 'version');

    const ecosystem: Ecosystem = purlInfo?.ecosystem || 'npm';
    const name = purlInfo?.name || (group && rawName ? `${group}:${rawName}` : rawName);
    const version = purlInfo?.version || cleanSemver(rawVer);
    if (!name || !version) continue;

    const pkg: ParsedPackage = {
      id: uid('cdxxml'),
      ecosystem,
      name,
      version,
      rawVersion: rawVer || version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'cyclonedx-xml',
    };
    const key = `${ecosystem}::${name}@${version}`;
    if (!seen.has(key)) {
      seen.add(key);
      packages.push(pkg);
    }
    if (bomRef) refMap.set(bomRef, pkg);
    if (purl) refMap.set(purl, pkg);
  }

  let vpos = 0;
  while (vpos < content.length && artifacts.length < MAX_PARSED_PACKAGES) {
    const start = findXmlOpenTag(content, 'vulnerability', vpos);
    if (start === -1) break;
    const end = content.indexOf('</vulnerability>', start);
    if (end === -1) break;
    const block = content.slice(start, end + '</vulnerability>'.length);
    vpos = end + '</vulnerability>'.length;

    const cveId = extractXmlTagText(block, 'id').toUpperCase();
    const severity = normalizeSeverity(extractXmlTagText(block, 'severity') || 'HIGH');
    const ref = extractXmlTagText(block, 'ref');
    const matched = ref ? refMap.get(ref) : undefined;
    const fromPurl = !matched && ref ? parsePurl(ref) : null;
    if (!cveId && !matched) continue;

    artifacts.push({
      id: uid('cdxxmlv'),
      scanner: 'CycloneDX VEX',
      artifactName: filename,
      packageName: matched?.name || fromPurl?.name || ref || 'unknown-component',
      ecosystem: matched?.ecosystem || fromPurl?.ecosystem || 'npm',
      detectedVersion: matched?.version || fromPurl?.version || '',
      cveId: cveId || undefined,
      severity,
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}

// 22. OWASP Dependency-Check XML report parser (works 100% offline!)
export function parseOwaspDependencyCheckXml(
  content: string,
  filename = 'dependency-check-report.xml'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  assertSafeXmlInput(content);
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seen = new Set<string>();

  let pos = 0;
  while (pos < content.length && packages.length < MAX_PARSED_PACKAGES) {
    const start = findXmlOpenTag(content, 'dependency', pos);
    if (start === -1) break;
    const end = content.indexOf('</dependency>', start);
    if (end === -1) break;
    const block = content.slice(start, end + '</dependency>'.length);
    pos = end + '</dependency>'.length;

    const fileName = extractXmlTagText(block, 'fileName');
    const pkgStart = findXmlOpenTag(block, 'package', 0);
    const pkgEnd = pkgStart !== -1 ? block.indexOf('</package>', pkgStart) : -1;
    const pkgBlock = pkgStart !== -1 && pkgEnd !== -1 ? block.slice(pkgStart, pkgEnd + '</package>'.length) : '';
    const idTag = (pkgBlock ? extractXmlTagText(pkgBlock, 'id') : '') || extractXmlTagText(block, 'id');
    const purlInfo = idTag.startsWith('pkg:') ? parsePurl(idTag) : null;
    const ecosystem: Ecosystem = purlInfo?.ecosystem || (fileName.endsWith('.jar') ? 'Maven' : 'npm');
    const pkgName = purlInfo?.name || fileName.replace(/\.(jar|tgz|whl|nupkg)$/i, '');
    const version = purlInfo?.version || '';

    if (pkgName && version) {
      const key = `${ecosystem}::${pkgName}@${version}`;
      if (!seen.has(key)) {
        seen.add(key);
        packages.push({
          id: uid('odc'),
          ecosystem,
          name: pkgName,
          version,
          rawVersion: version,
          scope: 'runtime',
          sourceFile: filename,
          sourceType: 'owasp-dc-xml',
        });
      }
    }

    let vpos = 0;
    while (vpos < block.length && artifacts.length < MAX_PARSED_PACKAGES) {
      const vs = findXmlOpenTag(block, 'vulnerability', vpos);
      if (vs === -1) break;
      const ve = block.indexOf('</vulnerability>', vs);
      if (ve === -1) break;
      const vblock = block.slice(vs, ve + '</vulnerability>'.length);
      vpos = ve + '</vulnerability>'.length;

      const cveId = extractXmlTagText(vblock, 'name').toUpperCase();
      const severity = normalizeSeverity(extractXmlTagText(vblock, 'severity'));
      if (!cveId) continue;

      artifacts.push({
        id: uid('odcv'),
        scanner: 'OWASP Dependency-Check',
        artifactName: fileName || filename,
        packageName: pkgName || 'unknown',
        ecosystem,
        detectedVersion: version,
        cveId,
        severity,
        sourceFile: filename,
      });
    }
  }

  return { packages, artifacts };
}

// 23. Container & Orchestration YAML parser (docker-compose.yml, Kubernetes, Helm, CI YAML)
export function parseContainerYaml(
  content: string,
  filename = 'docker-compose.yml'
): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  lines.forEach((rawLine, idx) => {
    if (packages.length >= MAX_PARSED_PACKAGES) return;
    if (rawLine.length > 2000) return;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;

    const noDash = trimmed.startsWith('- ') ? trimmed.slice(2).trim() : trimmed;
    if (!noDash.toLowerCase().startsWith('image:')) return;

    let rawVal = noDash.slice('image:'.length).trim();
    const commentIdx = rawVal.indexOf(' #');
    if (commentIdx !== -1) rawVal = rawVal.slice(0, commentIdx).trim();
    if (
      (rawVal.startsWith('"') && rawVal.endsWith('"')) ||
      (rawVal.startsWith("'") && rawVal.endsWith("'"))
    ) {
      rawVal = rawVal.slice(1, -1).trim();
    }
    if (!rawVal || rawVal.includes('${{') || rawVal.startsWith('$')) return;

    const withoutDigest = rawVal.split('@')[0];
    const lastSlash = withoutDigest.lastIndexOf('/');
    const lastColon = withoutDigest.lastIndexOf(':');
    const hasTag = lastColon > lastSlash;
    const imageName = hasTag ? withoutDigest.slice(0, lastColon) : withoutDigest;
    const tag = hasTag ? withoutDigest.slice(lastColon + 1) : 'latest';
    if (!imageName) return;

    const key = `${imageName}:${tag}`;
    if (seen.has(key)) return;
    seen.add(key);

    packages.push({
      id: uid('yamlimg'),
      ecosystem: 'Docker',
      name: imageName,
      version: tag,
      rawVersion: rawVal,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'container-yaml',
      lineNumber: idx + 1,
    });
  });

  return packages;
}

// 24. Universal Scanner JSON parser (npm audit --json, Snyk CLI JSON, Dependabot & generic findings JSON)
export function parseUniversalScannerJson(
  content: string,
  filename = 'scanner-report.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const parsed = safeJsonObject<Record<string, any>>(content, 'scanner JSON report');
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPkgs = new Set<string>();

  const recordPkg = (eco: Ecosystem, name: string, version: string) => {
    if (!name || !version || packages.length >= MAX_PARSED_PACKAGES) return;
    const key = `${eco}::${name}@${version}`;
    if (seenPkgs.has(key)) return;
    seenPkgs.add(key);
    packages.push({
      id: uid('scnpkg'),
      ecosystem: eco,
      name,
      version,
      rawVersion: version,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'scanner-json',
    });
  };

  // A. npm audit --json v2 (`vulnerabilities` object keyed by package name)
  if (
    parsed.vulnerabilities &&
    !Array.isArray(parsed.vulnerabilities) &&
    typeof parsed.vulnerabilities === 'object'
  ) {
    for (const [pkgName, entry] of Object.entries(parsed.vulnerabilities as Record<string, any>)) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      if (!entry || typeof entry !== 'object') continue;
      const viaList = Array.isArray(entry.via) ? entry.via : [];
      const detailedVia = viaList.filter((v: unknown) => v && typeof v === 'object') as Array<
        Record<string, any>
      >;
      const detectedVer = cleanSemver(String(entry.range || ''));
      const fixedVer =
        typeof entry.fixAvailable === 'object' && entry.fixAvailable?.version
          ? cleanSemver(String(entry.fixAvailable.version))
          : undefined;

      if (detailedVia.length > 0) {
        for (const v of detailedVia) {
          if (artifacts.length >= MAX_PARSED_PACKAGES) break;
          const urlStr = String(v.url || '');
          const ghsaMatch = urlStr.match(/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/i);
          const cveId = ghsaMatch
            ? ghsaMatch[0].toUpperCase()
            : v.source
            ? `NPM-${v.source}`
            : undefined;
          artifacts.push({
            id: uid('npmaud'),
            scanner: 'npm audit',
            artifactName: filename,
            packageName: pkgName,
            ecosystem: 'npm',
            detectedVersion: detectedVer,
            cveId,
            fixedVersion: fixedVer,
            severity: normalizeSeverity(v.severity || entry.severity),
            sourceFile: filename,
          });
        }
      } else {
        artifacts.push({
          id: uid('npmaud'),
          scanner: 'npm audit',
          artifactName: filename,
          packageName: pkgName,
          ecosystem: 'npm',
          detectedVersion: detectedVer,
          fixedVersion: fixedVer,
          severity: normalizeSeverity(entry.severity),
          sourceFile: filename,
        });
      }
    }
    return { packages, artifacts };
  }

  // B. Snyk CLI JSON (`vulnerabilities` array with packageName / identifiers)
  if (Array.isArray(parsed.vulnerabilities)) {
    const fallbackEco = mapTrivyTypeToEcosystem(parsed.packageManager);
    for (const v of parsed.vulnerabilities as Array<Record<string, any>>) {
      if (artifacts.length >= MAX_PARSED_PACKAGES) break;
      const pkgName = String(v.packageName || v.moduleName || v.name || '');
      if (!pkgName) continue;
      const ver = cleanSemver(String(v.version || ''));
      const cveId = String(
        v.identifiers?.CVE?.[0] || v.identifiers?.GHSA?.[0] || v.cve || v.id || ''
      ).toUpperCase();
      const fixedVer = Array.isArray(v.fixedIn) && v.fixedIn[0]
        ? cleanSemver(String(v.fixedIn[0]))
        : v.fixedVersion
        ? cleanSemver(String(v.fixedVersion))
        : undefined;
      recordPkg(fallbackEco, pkgName, ver);
      artifacts.push({
        id: uid('snyk'),
        scanner: v.identifiers || String(v.id || '').startsWith('SNYK-') ? 'Snyk' : 'Scanner JSON',
        artifactName: String(parsed.projectName || parsed.displayTargetFile || filename),
        packageName: pkgName,
        ecosystem: fallbackEco,
        detectedVersion: ver,
        cveId: cveId || undefined,
        fixedVersion: fixedVer,
        severity: normalizeSeverity(v.severity),
        sourceFile: filename,
      });
    }
    return { packages, artifacts };
  }

  // C. Generic scanner JSON (`findings`, `issues`, `alerts`, or `advisories` object)
  const genericList: Array<Record<string, any>> = Array.isArray(parsed.findings)
    ? parsed.findings
    : Array.isArray(parsed.issues)
    ? parsed.issues
    : Array.isArray(parsed.alerts)
    ? parsed.alerts
    : parsed.advisories && typeof parsed.advisories === 'object'
    ? (Object.values(parsed.advisories) as Array<Record<string, any>>)
    : [];

  for (const item of genericList) {
    if (artifacts.length >= MAX_PARSED_PACKAGES) break;
    if (!item || typeof item !== 'object') continue;
    const purlInfo = typeof item.purl === 'string' ? parsePurl(item.purl) : null;
    const eco =
      purlInfo?.ecosystem ||
      (item.ecosystem ? mapTrivyTypeToEcosystem(String(item.ecosystem)) : 'npm');
    const pkgName =
      purlInfo?.name ||
      String(
        item.packageName ||
          item.package ||
          item.module_name ||
          item.component ||
          item.dependency?.package?.name ||
          item.file ||
          ''
      );
    if (!pkgName) continue;
    const ver =
      purlInfo?.version ||
      cleanSemver(String(item.installedVersion || item.version || item.detectedVersion || ''));
    const cveId = String(
      item.cveId ||
        item.cve ||
        item.cves?.[0] ||
        item.vulnerabilityId ||
        item.security_advisory?.cve_id ||
        item.id ||
        ''
    ).toUpperCase();
    const fixedVer =
      item.fixedVersion || item.patched_versions
        ? cleanSemver(String(item.fixedVersion || item.patched_versions))
        : undefined;

    recordPkg(eco, pkgName, ver);
    artifacts.push({
      id: uid('scn'),
      scanner: parsed.advisories ? 'npm audit' : 'Scanner JSON',
      artifactName: String(item.artifact || item.target || filename),
      packageName: pkgName,
      ecosystem: eco,
      detectedVersion: ver,
      cveId: cveId || undefined,
      fixedVersion: fixedVer,
      severity: normalizeSeverity(
        item.severity || item.security_advisory?.severity || item.risk || 'MEDIUM'
      ),
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}

// 25. Terraform HCL parser (.terraform.lock.hcl, versions.tf, main.tf providers & modules)
export function parseTerraformHcl(
  content: string,
  filename = 'versions.tf'
): ParsedPackage[] {
  const packages: ParsedPackage[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  interface HclFrame {
    headerName?: string;
    source?: string;
    version?: string;
    lineNumber: number;
  }

  const stack: HclFrame[] = [];

  const emitFrame = (frame: HclFrame) => {
    if (packages.length >= MAX_PARSED_PACKAGES) return;
    const rawSource = (frame.source || frame.headerName || '').trim();
    const rawVer = (frame.version || '').trim();
    if (!rawSource || !rawVer) return;
    // Skip local relative Terraform modules (./modules/...)
    if (rawSource.startsWith('./') || rawSource.startsWith('../')) return;

    const normalizedName = rawSource.replace(/^registry\.terraform\.io\//i, '');
    const cleanV = cleanSemver(rawVer.split(',')[0].trim());
    if (!normalizedName || !cleanV || !/^\d/.test(cleanV)) return;

    const key = `${normalizedName.toLowerCase()}@${cleanV}`;
    if (seen.has(key)) return;
    seen.add(key);

    packages.push({
      id: uid('tf'),
      ecosystem: 'Cloud / IaC',
      name: normalizedName,
      version: cleanV,
      rawVersion: rawVer,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'terraform-hcl',
      lineNumber: frame.lineNumber,
    });
  };

  for (let i = 0; i < lines.length; i += 1) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    const rawLine = lines[i];
    if (rawLine.length > 2000) continue;

    // Strip full-line comments quickly
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    // Detect opening HCL block: provider "...", module "...", or `<key> = {`
    const providerMatch = trimmed.match(/^provider\s+"([^"]+)"\s*\{(.*)$/);
    if (providerMatch) {
      const rest = providerMatch[2];
      const frame: HclFrame = { headerName: providerMatch[1], lineNumber: i + 1 };
      const inlineVer = rest.match(/\bversion\s*=\s*"([^"]+)"/);
      if (inlineVer) frame.version = inlineVer[1];
      if (rest.includes('}')) {
        emitFrame(frame);
      } else {
        stack.push(frame);
      }
      continue;
    }

    const moduleMatch = trimmed.match(/^module\s+"([^"]+)"\s*\{(.*)$/);
    if (moduleMatch) {
      const rest = moduleMatch[2];
      const frame: HclFrame = { lineNumber: i + 1 };
      const inlineSrc = rest.match(/\bsource\s*=\s*"([^"]+)"/);
      const inlineVer = rest.match(/\bversion\s*=\s*"([^"]+)"/);
      if (inlineSrc) frame.source = inlineSrc[1];
      if (inlineVer) frame.version = inlineVer[1];
      if (rest.includes('}')) {
        emitFrame(frame);
      } else {
        stack.push(frame);
      }
      continue;
    }

    // Inline or multi-line required_providers entry (including compact single-line `terraform { required_providers { aws = { ... } } }`)
    const assignObjMatch = trimmed.match(/(?:^|\{\s*)([A-Za-z0-9_-]+)\s*=\s*\{([^{}]{1,400})(?:\}|$)/);
    if (assignObjMatch && (trimmed.includes('source') || trimmed.includes('version') || !trimmed.includes('{'))) {
      const rest = assignObjMatch[2];
      const frame: HclFrame = { lineNumber: i + 1 };
      const inlineSrc = rest.match(/\bsource\s*=\s*"([^"]+)"/);
      const inlineVer = rest.match(/\bversion\s*=\s*"([^"]+)"/);
      if (inlineSrc) frame.source = inlineSrc[1];
      if (inlineVer) frame.version = inlineVer[1];
      if (trimmed.includes('}')) {
        emitFrame(frame);
      } else {
        stack.push(frame);
      }
      continue;
    }

    const multiAssignMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*=\s*\{$/);
    if (multiAssignMatch) {
      stack.push({ lineNumber: i + 1 });
      continue;
    }

    // Any other block opening (terraform {, required_providers {, etc.)
    if (trimmed.endsWith('{')) {
      stack.push({ lineNumber: i + 1 });
      continue;
    }

    // Inside a frame, capture `source = "..."` and `version = "..."`
    const top = stack[stack.length - 1];
    if (top) {
      const srcMatch = trimmed.match(/^source\s*=\s*"([^"]+)"/);
      if (srcMatch) top.source = srcMatch[1];

      const verMatch = trimmed.match(/^version\s*=\s*"([^"]+)"/);
      if (verMatch) top.version = verMatch[1];
    }

    if (trimmed === '}' || trimmed.startsWith('}')) {
      const popped = stack.pop();
      if (popped) emitFrame(popped);
    }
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

// 33. GitHub Actions Workflow Supply-Chain Parser (.github/workflows/*.yml)
export function parseGitHubActionsWorkflow(
  content: string,
  filename = '.github/workflows/ci.yml'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seen = new Set<string>();
  const lines = content.split(/\r?\n/);

  let idx = 0;
  let hasWriteAll = false;
  let hasPrTarget = false;

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.replace(/#.*$/, '').trim();
    if (!trimmed) continue;

    if (/^permissions\s*:\s*write-all\b/i.test(trimmed)) {
      hasWriteAll = true;
    }
    if (/\bpull_request_target\b/.test(trimmed)) {
      hasPrTarget = true;
    }

    const usesMatch = trimmed.match(/^-?\s*uses\s*:\s*["']?([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)@([^"'\s#]+)["']?/);
    if (!usesMatch) continue;

    const actionName = usesMatch[1].trim();
    const ref = usesMatch[2].trim();
    const key = `${actionName.toLowerCase()}@${ref}`;
    if (seen.has(key)) continue;
    seen.add(key);

    packages.push({
      id: `gha-${idx++}-${actionName}-${ref}`,
      ecosystem: 'GitHub Actions',
      name: actionName,
      version: ref,
      rawVersion: ref,
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'github-actions',
      lineNumber: i + 1,
    });

    const isCommitSha = /^[0-9a-f]{40}$/i.test(ref);
    if (!isCommitSha) {
      const isMutableBranch = /^(main|master|latest|head|dev)$/i.test(ref);
      artifacts.push({
        id: `gha-unpinned-${idx}-${actionName}`,
        scanner: 'Scanner JSON',
        artifactName: filename,
        packageName: actionName,
        ecosystem: 'GitHub Actions',
        detectedVersion: ref,
        cveId: isMutableBranch ? 'GHA-UNPINNED-BRANCH' : 'GHA-UNPINNED-TAG',
        fixedVersion: '<40-char-commit-sha>',
        severity: isMutableBranch ? 'HIGH' : 'MEDIUM',
        sourceFile: filename,
      });
    }
  }

  if (hasWriteAll) {
    artifacts.push({
      id: `gha-write-all-${filename}`,
      scanner: 'Scanner JSON',
      artifactName: filename,
      packageName: 'github-workflow-permissions',
      ecosystem: 'GitHub Actions',
      detectedVersion: 'write-all',
      cveId: 'GHA-EXCESSIVE-PERMISSIONS',
      fixedVersion: 'contents: read',
      severity: 'HIGH',
      sourceFile: filename,
    });
  }

  if (hasPrTarget) {
    artifacts.push({
      id: `gha-pr-target-${filename}`,
      scanner: 'Scanner JSON',
      artifactName: filename,
      packageName: 'pull_request_target',
      ecosystem: 'GitHub Actions',
      detectedVersion: 'pull_request_target',
      cveId: 'GHA-PR-TARGET-INJECTION',
      fixedVersion: 'pull_request (least privilege)',
      severity: 'HIGH',
      sourceFile: filename,
    });
  }

  return { packages, artifacts };
}



