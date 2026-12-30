/**
 * Document ingestion service implementing a clean Strategy/Registry pattern
 * and discriminated Result types per architecture-patterns & typescript-coding-standards.
 */

import {
  getParserPluginForType,
  matchCustomParserPlugin,
  type ParserPluginOutput,
  registerBuiltinParserPlugins,
  sanitizeParserPluginOutput,
} from '@/src/lib/parser-registry';
import {
  detectSourceFileType,
  parseAiArtifact,
  parseArtifactScanJson,
  parseBuildGradle,
  parseBunLock,
  parseCargoLock,
  parseCargoToml,
  parseCisaKevJson,
  parseComposerLock,
  parseContainerYaml,
  parseCsprojXml,
  parseCycloneDxSbom,
  parseCycloneDxXml,
  parseDockerfile,
  parseGemfileLock,
  parseGitHubActionsWorkflow,
  parseGoMod,
  parseGrypeJson,
  parseMcpConfig,
  parseOwaspDependencyCheckXml,
  parsePackageJson,
  parsePackageLockJson,
  parsePnpmLockYaml,
  parsePoetryLock,
  parsePomXml,
  parsePyprojectToml,
  parseRequirementsTxt,
  parseSarifJson,
  parseServiceNowVit,
  parseSpdxSbom,
  parseTerraformHcl,
  parseTrivyJson,
  parseUniversalScannerJson,
  parseUvLock,
  parseYarnLock,
} from '@/src/lib/parsers';
import { generateSafeId, MAX_LOCAL_FILE_BYTES } from '@/src/lib/sanitize';
import type {
  ArtifactScanRecord,
  CisaKevCatalog,
  IngestedDocument,
  ParsedPackage,
  ServiceNowVitRecord,
  SourceFileType,
} from '@/src/types/vulnlens';

export interface ParsedDocumentBundle {
  readonly doc: IngestedDocument;
  readonly packages: ParsedPackage[];
  readonly vits: ServiceNowVitRecord[];
  readonly artifacts: ArtifactScanRecord[];
  readonly kevCatalog?: CisaKevCatalog;
}

export type ParseResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: string };

interface ParserStrategyOutput {
  packages?: ParsedPackage[];
  vits?: ServiceNowVitRecord[];
  artifacts?: ArtifactScanRecord[];
  kevCatalog?: CisaKevCatalog;
  summary: string;
}

type DocumentParserStrategy = (content: string, filename: string) => ParserStrategyOutput;

const PARSER_STRATEGIES: Readonly<Record<SourceFileType, DocumentParserStrategy>> = {
  'pom.xml': (content, filename) => {
    const packages = parsePomXml(content, filename);
    return { packages, summary: `${packages.length} Maven dependencies parsed` };
  },
  'build.gradle': (content, filename) => {
    const packages = parseBuildGradle(content, filename);
    return { packages, summary: `${packages.length} Gradle dependencies parsed` };
  },
  csproj: (content, filename) => {
    const packages = parseCsprojXml(content, filename);
    return { packages, summary: `${packages.length} .NET NuGet packages parsed` };
  },
  'package.json': (content, filename) => {
    const packages = parsePackageJson(content, filename);
    const runtimeCount = packages.filter((p) => p.scope === 'runtime').length;
    const devCount = packages.length - runtimeCount;
    return {
      packages,
      summary: `${packages.length} npm packages (${runtimeCount} runtime, ${devCount} dev)`,
    };
  },
  'package-lock.json': (content, filename) => {
    const packages = parsePackageLockJson(content, filename);
    return { packages, summary: `${packages.length} npm lockfile packages parsed` };
  },
  'pnpm-lock.yaml': (content, filename) => {
    const packages = parsePnpmLockYaml(content, filename);
    return { packages, summary: `${packages.length} pnpm lockfile packages parsed` };
  },
  'yarn.lock': (content, filename) => {
    const packages = parseYarnLock(content, filename);
    return { packages, summary: `${packages.length} Yarn lockfile packages parsed` };
  },
  'bun.lock': (content, filename) => {
    const packages = parseBunLock(content, filename);
    return { packages, summary: `${packages.length} Bun lockfile packages parsed` };
  },
  'requirements.txt': (content, filename) => {
    const packages = parseRequirementsTxt(content, filename);
    return { packages, summary: `${packages.length} PyPI requirements parsed` };
  },
  'pyproject.toml': (content, filename) => {
    const packages = parsePyprojectToml(content, filename);
    return { packages, summary: `${packages.length} pyproject.toml dependencies parsed` };
  },
  'poetry.lock': (content, filename) => {
    const packages = parsePoetryLock(content, filename);
    return { packages, summary: `${packages.length} Poetry PyPI packages parsed` };
  },
  'uv.lock': (content, filename) => {
    const packages = parseUvLock(content, filename);
    return { packages, summary: `${packages.length} uv lockfile PyPI packages parsed` };
  },
  'go.mod': (content, filename) => {
    const packages = parseGoMod(content, filename);
    return { packages, summary: `${packages.length} Go modules parsed` };
  },
  'Cargo.toml': (content, filename) => {
    const packages = parseCargoToml(content, filename);
    return { packages, summary: `${packages.length} Cargo.toml Rust dependencies parsed` };
  },
  'Cargo.lock': (content, filename) => {
    const packages = parseCargoLock(content, filename);
    return { packages, summary: `${packages.length} Rust crates parsed` };
  },
  'composer.lock': (content, filename) => {
    const packages = parseComposerLock(content, filename);
    return { packages, summary: `${packages.length} Composer Packagist packages parsed` };
  },
  'Gemfile.lock': (content, filename) => {
    const packages = parseGemfileLock(content, filename);
    return { packages, summary: `${packages.length} RubyGems lockfile gems parsed` };
  },
  'github-actions': (content, filename) => {
    const { packages, artifacts } = parseGitHubActionsWorkflow(content, filename);
    return {
      packages,
      artifacts,
      summary: `${packages.length} GitHub Action${packages.length === 1 ? '' : 's'} + ${artifacts.length} supply-chain check${artifacts.length === 1 ? '' : 's'}`,
    };
  },
  'mcp-config': (content, filename) => {
    const { packages, artifacts } = parseMcpConfig(content, filename);
    return {
      packages,
      artifacts,
      summary: `${packages.length} MCP server package${packages.length === 1 ? '' : 's'} + ${artifacts.length} agentic security check${artifacts.length === 1 ? '' : 's'}`,
    };
  },
  'ai-artifact': (content, filename) => {
    const { packages, artifacts } = parseAiArtifact(content, filename);
    return {
      packages,
      artifacts,
      summary: `${artifacts.length} AI artifact security check${artifacts.length === 1 ? '' : 's'}`,
    };
  },
  Dockerfile: (content, filename) => {
    const packages = parseDockerfile(content, filename);
    return {
      packages,
      summary: `${packages.length} Docker FROM base image${packages.length === 1 ? '' : 's'} extracted`,
    };
  },
  'container-yaml': (content, filename) => {
    const packages = parseContainerYaml(content, filename);
    return {
      packages,
      summary: `${packages.length} container image${packages.length === 1 ? '' : 's'} extracted from YAML`,
    };
  },
  'terraform-hcl': (content, filename) => {
    const packages = parseTerraformHcl(content, filename);
    return {
      packages,
      summary: `${packages.length} Terraform provider / module${packages.length === 1 ? '' : 's'} parsed`,
    };
  },
  'cyclonedx-sbom': (content, filename) => {
    const { packages, artifacts } = parseCycloneDxSbom(content, filename);
    return {
      packages,
      artifacts,
      summary:
        artifacts.length > 0
          ? `${packages.length} CycloneDX components + ${artifacts.length} VEX advisories`
          : `${packages.length} CycloneDX SBOM components parsed`,
    };
  },
  'cyclonedx-xml': (content, filename) => {
    const { packages, artifacts } = parseCycloneDxXml(content, filename);
    return {
      packages,
      artifacts,
      summary:
        artifacts.length > 0
          ? `${packages.length} CycloneDX XML components + ${artifacts.length} VEX advisories`
          : `${packages.length} CycloneDX XML SBOM components parsed`,
    };
  },
  'spdx-sbom': (content, filename) => {
    const packages = parseSpdxSbom(content, filename);
    return { packages, summary: `${packages.length} SPDX SBOM components parsed` };
  },
  'owasp-dc-xml': (content, filename) => {
    const { packages, artifacts } = parseOwaspDependencyCheckXml(content, filename);
    return {
      packages,
      artifacts,
      summary: `${artifacts.length} OWASP Dependency-Check findings + ${packages.length} packages parsed`,
    };
  },
  'trivy-json': (content, filename) => {
    const { packages, artifacts } = parseTrivyJson(content, filename);
    return {
      packages,
      artifacts,
      summary: `${artifacts.length} Trivy findings + ${packages.length} packages parsed`,
    };
  },
  'grype-json': (content, filename) => {
    const { packages, artifacts } = parseGrypeJson(content, filename);
    return {
      packages,
      artifacts,
      summary: `${artifacts.length} Grype findings + ${packages.length} packages parsed`,
    };
  },
  sarif: (content, filename) => {
    const artifacts = parseSarifJson(content, filename);
    return { artifacts, summary: `${artifacts.length} SARIF 2.1.0 findings parsed` };
  },
  'scanner-json': (content, filename) => {
    const { packages, artifacts } = parseUniversalScannerJson(content, filename);
    return {
      packages,
      artifacts,
      summary: `${artifacts.length} scanner JSON findings + ${packages.length} packages parsed`,
    };
  },
  'servicenow-vit': (content, filename) => {
    const vits = parseServiceNowVit(content, filename);
    return { vits, summary: `${vits.length} issue / tracker records parsed` };
  },
  'jfrog-xray': (content, filename) => {
    const artifacts = parseArtifactScanJson(content, filename);
    return { artifacts, summary: `${artifacts.length} artifact scan vulnerability records parsed` };
  },
  'prisma-cloud': (content, filename) => {
    const artifacts = parseArtifactScanJson(content, filename);
    return { artifacts, summary: `${artifacts.length} container scan vulnerability records parsed` };
  },
  'cisa-kev': (content) => {
    const kevCatalog = parseCisaKevJson(content);
    return {
      kevCatalog,
      summary: `CISA KEV v${kevCatalog.catalogVersion} (${kevCatalog.vulnerabilities.length} CVEs)`,
    };
  },
};

registerBuiltinParserPlugins(PARSER_STRATEGIES);

export function parseSingleDocument(
  filename: string,
  content: string,
  explicitType?: SourceFileType
): ParseResult<ParsedDocumentBundle> {
  try {
    const sizeBytes = new Blob([content]).size;
    if (sizeBytes > MAX_LOCAL_FILE_BYTES) {
      return {
        ok: false,
        error: `File exceeds the 15 MB local parsing limit (${(sizeBytes / (1024 * 1024)).toFixed(1)} MB).`,
      };
    }

    const customPlugin = explicitType ? undefined : matchCustomParserPlugin(filename, content);
    const fileType = customPlugin?.fileType ?? explicitType ?? detectSourceFileType(filename, content);
    const plugin = customPlugin ?? getParserPluginForType(fileType);
    const rawOutput: ParserPluginOutput = plugin
      ? plugin.parse(content, filename)
      : PARSER_STRATEGIES[fileType](content, filename);
    const output = customPlugin ? sanitizeParserPluginOutput(rawOutput) : rawOutput;

    const packages = output.packages ?? [];
    const vits = output.vits ?? [];
    const artifacts = output.artifacts ?? [];
    const kevCatalog = output.kevCatalog;

    const doc: IngestedDocument = {
      id: generateSafeId('doc'),
      filename: filename.slice(0, 200),
      fileType,
      sizeBytes,
      uploadedAt: new Date().toISOString(),
      itemCount:
        packages.length || vits.length || artifacts.length || kevCatalog?.vulnerabilities.length || 0,
      summary: output.summary,
      rawContent: content,
    };

    return {
      ok: true,
      value: { doc, packages, vits, artifacts, kevCatalog },
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : 'Unable to parse document',
    };
  }
}

export function formatCountdown(seconds: number): string {
  const safeSeconds = Math.max(0, Math.floor(seconds));
  const m = Math.floor(safeSeconds / 60);
  const s = safeSeconds % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}
