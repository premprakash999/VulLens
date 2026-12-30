/** Auto-detection of an uploaded file's SourceFileType from its name and content. */
import { isAiArtifactFilename } from '@/src/lib/parsers/ai-artifacts';
import { safeJsonParse, stripJsoncCommentsAndTrailingCommas } from '@/src/lib/parsers/shared';
import type { SourceFileType } from '@/src/types/vulnlens';

function isMcpServersObject(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return false;
  const entries = Object.values(obj as Record<string, unknown>);
  if (entries.length === 0) return false;
  return entries.some((entry) => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
    const e = entry as Record<string, unknown>;
    return (
      (typeof e.command === 'string' && e.command.trim().length > 0) ||
      (typeof e.url === 'string' && e.url.trim().length > 0) ||
      (typeof e.serverUrl === 'string' && e.serverUrl.trim().length > 0)
    );
  });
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
  const baseName = lower.split('/').pop() || lower;
  if (
    baseName === 'mcp.json' ||
    baseName === '.mcp.json' ||
    baseName === 'mcp-config.json' ||
    baseName === 'mcp_config.json' ||
    baseName === 'claude_desktop_config.json' ||
    (lower.endsWith('.json') && /"mcpServers"\s*:/.test(content))
  ) {
    return 'mcp-config';
  }
  if (isAiArtifactFilename(filename)) {
    return 'ai-artifact';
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
      if (
        parsed &&
        !Array.isArray(parsed) &&
        (isMcpServersObject(parsed.mcpServers) || isMcpServersObject(parsed.servers))
      ) {
        return 'mcp-config';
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
      // Check JSONC bun.lock or VS Code MCP config fallback
      if (/"lockfileVersion"\s*:/.test(trimmed) && /"packages"\s*:\s*\{/.test(trimmed)) {
        return 'bun.lock';
      }
      if (/"(?:mcpServers|servers)"\s*:\s*\{/.test(trimmed)) {
        try {
          const jsoncParsed = safeJsonParse<Record<string, unknown>>(
            stripJsoncCommentsAndTrailingCommas(trimmed)
          );
          if (
            jsoncParsed &&
            !Array.isArray(jsoncParsed) &&
            (isMcpServersObject(jsoncParsed.mcpServers) || isMcpServersObject(jsoncParsed.servers))
          ) {
            return 'mcp-config';
          }
        } catch {
          // ignore malformed JSONC
        }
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
