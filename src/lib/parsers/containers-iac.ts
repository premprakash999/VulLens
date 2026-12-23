/** Containers, CI and infrastructure-as-code: Dockerfile, container YAML, Terraform, GitHub Actions. */
import { cleanSemver, MAX_PARSED_PACKAGES, uid } from '@/src/lib/parsers/shared';
import { tryParseDockerfileWithWasm } from '@/src/lib/wasm-bridge';
import type { ArtifactScanRecord, ParsedPackage } from '@/src/types/vulnlens';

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
