/**
 * MCP & Agent Configuration Manifest Parser (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`, VS Code `servers`).
 *
 * Extracts MCP server packages for OSV correlation and flags concrete agentic
 * supply-chain and security risks (unpinned `npx`/`uvx`/`bunx`/`pnpx`/`pipx`/`deno`/Docker `:latest`,
 * dangerous `docker run` flags, shell wrappers, hardcoded secrets in `env` and HTTP `headers`,
 * plaintext remote HTTP transport, overly broad scopes, and `autoApprove`/`alwaysAllow` HITL bypasses).
 */
import {
  MAX_PARSED_PACKAGES,
  safeJsonObject,
  stripJsoncCommentsAndTrailingCommas,
  uid,
} from '@/src/lib/parsers/shared';
import type { ArtifactScanRecord, ParsedPackage } from '@/src/types/vulnlens';

const SENSITIVE_ENV_KEY_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE)/i;
const SENSITIVE_HEADER_KEY_RE = /(?:AUTHORIZATION|API[-_]?KEY|TOKEN|SECRET|AUTH|COOKIE|PASSWORD|CREDENTIAL|X-API)/i;
const LITERAL_SECRET_PREFIX_RE = /^(?:ghp_|github_pat_|gho_|sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-)/;
const PLACEHOLDER_VALUE_RE = /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|changeme|placeholder|example|test|dummy|xxx+|none|null|true|false)$/i;
const BROAD_PATH_ARGS = new Set(['/', '/*', 'c:\\', 'c:/', '~', '$home', '${home}', '--allow-all', '--dangerously-skip-permissions']);

const DOCKER_VALUE_FLAGS = new Set([
  '-e',
  '--env',
  '--env-file',
  '-v',
  '--volume',
  '-p',
  '--publish',
  '--name',
  '-u',
  '--user',
  '-w',
  '--workdir',
  '--network',
  '--net',
  '--mount',
  '--entrypoint',
  '-l',
  '--label',
  '--platform',
  '--pull',
  '--restart',
  '-h',
  '--hostname',
]);

function parseNpmSpecifier(spec: string): { name: string; version: string; pinned: boolean } {
  const trimmed = spec.trim();
  if (!trimmed) return { name: '', version: 'latest', pinned: false };

  // Scoped package: @scope/pkg or @scope/pkg@1.2.3
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    const atIdx = slashIdx > 0 ? trimmed.indexOf('@', slashIdx + 1) : -1;
    if (atIdx > 0) {
      const name = trimmed.slice(0, atIdx);
      const version = trimmed.slice(atIdx + 1);
      const pinned = /^\d+\.\d+\.\d+/.test(version);
      return { name, version, pinned };
    }
    return { name: trimmed, version: 'latest', pinned: false };
  }

  const atIdx = trimmed.indexOf('@');
  if (atIdx > 0) {
    const name = trimmed.slice(0, atIdx);
    const version = trimmed.slice(atIdx + 1);
    const pinned = /^\d+\.\d+\.\d+/.test(version);
    return { name, version, pinned };
  }
  return { name: trimmed, version: 'latest', pinned: false };
}

function parsePyPiSpecifier(spec: string): { name: string; version: string; pinned: boolean } {
  const trimmed = spec.trim();
  const eqMatch = /^([A-Za-z0-9._-]+)==([A-Za-z0-9._-]+)$/.exec(trimmed);
  if (eqMatch) {
    return { name: eqMatch[1], version: eqMatch[2], pinned: true };
  }
  const nameOnly = /^([A-Za-z0-9._-]+)/.exec(trimmed)?.[1] ?? '';
  return { name: nameOnly, version: 'latest', pinned: false };
}

function parseDockerImageRef(ref: string): { name: string; version: string; pinned: boolean } {
  const trimmed = ref.trim();
  if (!trimmed) return { name: '', version: 'latest', pinned: false };
  const digestIdx = trimmed.indexOf('@sha256:');
  if (digestIdx > 0) {
    const withoutDigest = trimmed.slice(0, digestIdx);
    const lastColon = withoutDigest.lastIndexOf(':');
    const lastSlash = withoutDigest.lastIndexOf('/');
    const name = lastColon > lastSlash ? withoutDigest.slice(0, lastColon) : withoutDigest;
    return { name, version: trimmed.slice(digestIdx + 1), pinned: true };
  }
  const lastColon = trimmed.lastIndexOf(':');
  const lastSlash = trimmed.lastIndexOf('/');
  if (lastColon > lastSlash) {
    const name = trimmed.slice(0, lastColon);
    const tag = trimmed.slice(lastColon + 1);
    const pinned = tag.length > 0 && tag.toLowerCase() !== 'latest';
    return { name, version: tag || 'latest', pinned };
  }
  return { name: trimmed, version: 'latest', pinned: false };
}

function isHostRootOrSocketMount(mountSpec: string): boolean {
  const trimmed = mountSpec.trim();
  // -v /:/host or -v /:/host:rw or -v /var/run/docker.sock:/var/run/docker.sock
  if (/^\/:(?:\/|$)/.test(trimmed)) return true;
  if (/\/var\/run\/docker\.sock/i.test(trimmed)) return true;
  // --mount type=bind,source=/,target=/host
  if (/(?:^|,)(?:source|src)=\/(?:,|$)/i.test(trimmed)) return true;
  return false;
}

function isLocalhostUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    return (
      u.hostname === 'localhost' ||
      u.hostname === '127.0.0.1' ||
      u.hostname === '[::1]' ||
      u.hostname === '::1'
    );
  } catch {
    return false;
  }
}

export function parseMcpConfig(
  content: string,
  filename = 'mcp.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const cleaned = stripJsoncCommentsAndTrailingCommas(content);
  const root = safeJsonObject<Record<string, unknown>>(cleaned, 'MCP configuration JSON');

  const rawServers =
    (root.mcpServers && typeof root.mcpServers === 'object' && !Array.isArray(root.mcpServers)
      ? (root.mcpServers as Record<string, unknown>)
      : null) ??
    (root.servers && typeof root.servers === 'object' && !Array.isArray(root.servers)
      ? (root.servers as Record<string, unknown>)
      : null);

  if (!rawServers) {
    return { packages: [], artifacts: [] };
  }

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPackages = new Set<string>();

  const recordPackage = (eco: ParsedPackage['ecosystem'], name: string, version: string, rawVersion: string) => {
    const pkgKey = `${eco}:${name.toLowerCase()}@${version}`;
    if (seenPackages.has(pkgKey) || packages.length >= MAX_PARSED_PACKAGES) return;
    seenPackages.add(pkgKey);
    packages.push({
      id: uid('mcp'),
      ecosystem: eco,
      name: name.slice(0, 260),
      version: version.slice(0, 128),
      rawVersion: rawVersion.slice(0, 128),
      scope: 'runtime',
      sourceFile: filename,
      sourceType: 'mcp-config',
    });
  };

  for (const [serverName, rawEntry] of Object.entries(rawServers)) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) continue;
    const entry = rawEntry as Record<string, unknown>;
    const safeServerName = serverName.slice(0, 120);

    const command = typeof entry.command === 'string' ? entry.command.trim() : '';
    const cmdLower = command.toLowerCase();
    const cmdBase = cmdLower.split(/[\\/]/).pop() || cmdLower;
    const args = Array.isArray(entry.args)
      ? entry.args.filter((a): a is string => typeof a === 'string').slice(0, 100)
      : [];

    // 1. Inspect npx / bunx / pnpx / uvx / pipx package runners for packages & unpinned auto-execution
    const isNpmRunner = cmdBase === 'npx' || cmdBase === 'bunx' || cmdBase === 'pnpx';
    const isPyPiRunner = cmdBase === 'uvx' || cmdBase === 'pipx';
    if (isNpmRunner || isPyPiRunner) {
      const hasAutoYes =
        args.some((a) => a === '-y' || a === '--yes') ||
        cmdBase === 'bunx' ||
        cmdBase === 'pnpx';
      const searchArgs =
        cmdBase === 'pipx' && args[0]?.toLowerCase() === 'run' ? args.slice(1) : args;
      const pkgArg = searchArgs.find((a) => a.trim().length > 0 && !a.startsWith('-'));

      if (pkgArg) {
        const parsed = isNpmRunner ? parseNpmSpecifier(pkgArg) : parsePyPiSpecifier(pkgArg);
        if (parsed.name) {
          const eco = isNpmRunner ? 'npm' : 'PyPI';
          recordPackage(eco, parsed.name, parsed.version, pkgArg);

          if (!parsed.pinned) {
            artifacts.push({
              id: uid('mcp-unpinned'),
              scanner: 'Scanner JSON',
              artifactName: `${filename} (${safeServerName})`,
              packageName: parsed.name.slice(0, 260),
              ecosystem: eco,
              detectedVersion: parsed.version,
              cveId: 'MCP-UNPINNED-NPX',
              fixedVersion: `${parsed.name}@<pinned-semver>`,
              severity: hasAutoYes ? 'HIGH' : 'MEDIUM',
              sourceFile: filename,
            });
          }
        }
      }
    }

    // 1b. Inspect `deno run` for `-A`/`--allow-all` and unpinned npm:/jsr: specifiers
    if (cmdBase === 'deno' && args.some((a) => a.toLowerCase() === 'run')) {
      const runIdx = args.findIndex((a) => a.toLowerCase() === 'run');
      const runArgs = args.slice(runIdx + 1);
      if (runArgs.some((a) => a === '-A' || a.toLowerCase() === '--allow-all')) {
        artifacts.push({
          id: uid('mcp-scope'),
          scanner: 'Scanner JSON',
          artifactName: `${filename} (${safeServerName})`,
          packageName: `mcp-server:${safeServerName}`,
          ecosystem: 'Cloud / IaC',
          detectedVersion: 'deno run -A',
          cveId: 'MCP-EXCESSIVE-SCOPE',
          fixedVersion: 'Explicit least-privilege Deno permissions (--allow-read=./workspace)',
          severity: 'HIGH',
          sourceFile: filename,
        });
      }
      const modArg = runArgs.find((a) => a.trim().length > 0 && !a.startsWith('-'));
      if (modArg) {
        if (modArg.startsWith('npm:')) {
          const parsed = parseNpmSpecifier(modArg.slice(4));
          if (parsed.name) {
            recordPackage('npm', parsed.name, parsed.version, modArg);
            if (!parsed.pinned) {
              artifacts.push({
                id: uid('mcp-unpinned'),
                scanner: 'Scanner JSON',
                artifactName: `${filename} (${safeServerName})`,
                packageName: parsed.name.slice(0, 260),
                ecosystem: 'npm',
                detectedVersion: parsed.version,
                cveId: 'MCP-UNPINNED-NPX',
                fixedVersion: `npm:${parsed.name}@<pinned-semver>`,
                severity: 'HIGH',
                sourceFile: filename,
              });
            }
          }
        } else if (modArg.startsWith('jsr:') || /^https?:\/\//i.test(modArg)) {
          const isPinned = /@\d+\.\d+\.\d+/.test(modArg);
          if (!isPinned) {
            artifacts.push({
              id: uid('mcp-unpinned'),
              scanner: 'Scanner JSON',
              artifactName: `${filename} (${safeServerName})`,
              packageName: modArg.slice(0, 260),
              ecosystem: 'npm',
              detectedVersion: 'latest',
              cveId: 'MCP-UNPINNED-NPX',
              fixedVersion: `${modArg}@<pinned-semver>`,
              severity: 'HIGH',
              sourceFile: filename,
            });
          }
        }
      }
    }

    // 1c. Inspect `docker run` / `podman run` for unpinned images and privileged/host flags
    if ((cmdBase === 'docker' || cmdBase === 'podman') && args.some((a) => a.toLowerCase() === 'run')) {
      const runIdx = args.findIndex((a) => a.toLowerCase() === 'run');
      const runArgs = args.slice(runIdx + 1);
      let imageRef = '';

      for (let i = 0; i < runArgs.length; i++) {
        const arg = runArgs[i];
        const argLower = arg.toLowerCase();

        if (argLower === '--privileged') {
          artifacts.push({
            id: uid('mcp-docker-priv'),
            scanner: 'Scanner JSON',
            artifactName: `${filename} (${safeServerName})`,
            packageName: `mcp-server:${safeServerName}`,
            ecosystem: 'Docker',
            detectedVersion: '--privileged',
            cveId: 'MCP-EXCESSIVE-SCOPE',
            fixedVersion: 'Remove --privileged and drop Linux capabilities (--cap-drop=ALL)',
            severity: 'CRITICAL',
            sourceFile: filename,
          });
          continue;
        }

        if (
          argLower === '--network=host' ||
          argLower === '--net=host' ||
          ((argLower === '--network' || argLower === '--net') && runArgs[i + 1]?.toLowerCase() === 'host')
        ) {
          artifacts.push({
            id: uid('mcp-docker-net'),
            scanner: 'Scanner JSON',
            artifactName: `${filename} (${safeServerName})`,
            packageName: `mcp-server:${safeServerName}`,
            ecosystem: 'Docker',
            detectedVersion: '--network=host',
            cveId: 'MCP-EXCESSIVE-SCOPE',
            fixedVersion: 'Use isolated bridge or --network=none',
            severity: 'HIGH',
            sourceFile: filename,
          });
          if (argLower === '--network' || argLower === '--net') i++;
          continue;
        }

        if (argLower === '-v' || argLower === '--volume' || argLower === '--mount') {
          const mountVal = runArgs[i + 1] ?? '';
          if (isHostRootOrSocketMount(mountVal)) {
            artifacts.push({
              id: uid('mcp-docker-mount'),
              scanner: 'Scanner JSON',
              artifactName: `${filename} (${safeServerName})`,
              packageName: `mcp-server:${safeServerName}`,
              ecosystem: 'Docker',
              detectedVersion: mountVal.slice(0, 64),
              cveId: 'MCP-EXCESSIVE-SCOPE',
              fixedVersion: 'Mount only a narrow workspace directory (read-only where possible)',
              severity: 'CRITICAL',
              sourceFile: filename,
            });
          }
          i++;
          continue;
        }

        if (argLower.startsWith('--volume=') || argLower.startsWith('-v=') || argLower.startsWith('--mount=')) {
          const mountVal = arg.slice(arg.indexOf('=') + 1);
          if (isHostRootOrSocketMount(mountVal)) {
            artifacts.push({
              id: uid('mcp-docker-mount'),
              scanner: 'Scanner JSON',
              artifactName: `${filename} (${safeServerName})`,
              packageName: `mcp-server:${safeServerName}`,
              ecosystem: 'Docker',
              detectedVersion: mountVal.slice(0, 64),
              cveId: 'MCP-EXCESSIVE-SCOPE',
              fixedVersion: 'Mount only a narrow workspace directory (read-only where possible)',
              severity: 'CRITICAL',
              sourceFile: filename,
            });
          }
          continue;
        }

        if (DOCKER_VALUE_FLAGS.has(argLower)) {
          i++;
          continue;
        }
        if (arg.startsWith('-')) continue;
        if (!imageRef) {
          imageRef = arg;
          break;
        }
      }

      if (imageRef) {
        const parsedImg = parseDockerImageRef(imageRef);
        if (parsedImg.name) {
          recordPackage('Docker', parsedImg.name, parsedImg.version, imageRef);
          if (!parsedImg.pinned) {
            artifacts.push({
              id: uid('mcp-unpinned-docker'),
              scanner: 'Scanner JSON',
              artifactName: `${filename} (${safeServerName})`,
              packageName: parsedImg.name.slice(0, 260),
              ecosystem: 'Docker',
              detectedVersion: parsedImg.version,
              cveId: 'MCP-UNPINNED-NPX',
              fixedVersion: `${parsedImg.name}@sha256:<digest>`,
              severity: 'HIGH',
              sourceFile: filename,
            });
          }
        }
      }
    }

    // 1d. Flag shell wrapper invocations (`sh -c`, `bash -c`, `cmd /c`, `powershell -c`)
    const isPosixShellWrapper =
      (cmdBase === 'sh' || cmdBase === 'bash' || cmdBase === 'zsh' || cmdBase === 'dash' || cmdBase === 'fish') &&
      args.some((a) => /^-[a-z]*c$/i.test(a.trim()));
    const isWindowsShellWrapper =
      ((cmdBase === 'cmd' || cmdBase === 'cmd.exe') && args.some((a) => a.trim().toLowerCase() === '/c')) ||
      ((cmdBase === 'powershell' || cmdBase === 'pwsh' || cmdBase === 'powershell.exe') &&
        args.some((a) => a.trim().toLowerCase() === '-c' || a.trim().toLowerCase() === '-command'));

    if (isPosixShellWrapper || isWindowsShellWrapper) {
      artifacts.push({
        id: uid('mcp-shell'),
        scanner: 'Scanner JSON',
        artifactName: `${filename} (${safeServerName})`,
        packageName: `mcp-server:${safeServerName}`,
        ecosystem: 'Cloud / IaC',
        detectedVersion: `${cmdBase} -c`,
        cveId: 'MCP-EXCESSIVE-SCOPE',
        fixedVersion: 'Invoke MCP server binary directly without shell wrapper',
        severity: 'HIGH',
        sourceFile: filename,
      });
    }

    // 2. Check remote MCP server URLs for plaintext HTTP transport
    const remoteUrl =
      (typeof entry.url === 'string' ? entry.url.trim() : '') ||
      (typeof entry.serverUrl === 'string' ? entry.serverUrl.trim() : '');
    if (remoteUrl && remoteUrl.toLowerCase().startsWith('http://') && !isLocalhostUrl(remoteUrl)) {
      artifacts.push({
        id: uid('mcp-http'),
        scanner: 'Scanner JSON',
        artifactName: `${filename} (${safeServerName})`,
        packageName: `mcp-server:${safeServerName}`,
        ecosystem: 'Cloud / IaC',
        detectedVersion: 'http://',
        cveId: 'MCP-INSECURE-TRANSPORT',
        fixedVersion: 'https:// (TLS required)',
        severity: 'HIGH',
        sourceFile: filename,
      });
    }

    // 3. Check for overly broad filesystem or shell bypass arguments
    const broadArg = args.find((a) => BROAD_PATH_ARGS.has(a.trim().toLowerCase()));
    if (broadArg && !(cmdBase === 'deno' && broadArg.trim().toLowerCase() === '--allow-all')) {
      artifacts.push({
        id: uid('mcp-scope'),
        scanner: 'Scanner JSON',
        artifactName: `${filename} (${safeServerName})`,
        packageName: `mcp-server:${safeServerName}`,
        ecosystem: 'Cloud / IaC',
        detectedVersion: broadArg.slice(0, 64),
        cveId: 'MCP-EXCESSIVE-SCOPE',
        fixedVersion: 'Scoped workspace path (least privilege)',
        severity: 'HIGH',
        sourceFile: filename,
      });
    }

    // 4. Check env blocks for literal hardcoded secrets (never emit the secret itself)
    if (entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env)) {
      for (const [envKey, envVal] of Object.entries(entry.env as Record<string, unknown>)) {
        if (typeof envVal !== 'string') continue;
        const val = envVal.trim();
        if (val.length < 8 || PLACEHOLDER_VALUE_RE.test(val)) continue;
        const looksSensitive =
          LITERAL_SECRET_PREFIX_RE.test(val) || SENSITIVE_ENV_KEY_RE.test(envKey);
        if (looksSensitive) {
          artifacts.push({
            id: uid('mcp-secret'),
            scanner: 'Scanner JSON',
            artifactName: `${filename} (${safeServerName})`,
            packageName: `mcp-env:${envKey.slice(0, 80)}`,
            ecosystem: 'Cloud / IaC',
            detectedVersion: 'redacted-secret',
            cveId: 'MCP-HARDCODED-SECRET',
            fixedVersion: `\${${envKey.slice(0, 80)}}`,
            severity: 'CRITICAL',
            sourceFile: filename,
          });
        }
      }
    }

    // 4b. Check HTTP headers for literal hardcoded secrets (never emit the secret itself)
    if (entry.headers && typeof entry.headers === 'object' && !Array.isArray(entry.headers)) {
      for (const [headerKey, headerVal] of Object.entries(entry.headers as Record<string, unknown>)) {
        if (typeof headerVal !== 'string') continue;
        const rawVal = headerVal.trim();
        const tokenPart = rawVal.replace(/^(?:Bearer|Basic|Token|ApiKey)\s+/i, '').trim();
        if (tokenPart.length < 8 || PLACEHOLDER_VALUE_RE.test(tokenPart) || /\$\{[^}]+\}/.test(rawVal)) {
          continue;
        }
        const looksSensitive =
          LITERAL_SECRET_PREFIX_RE.test(tokenPart) || SENSITIVE_HEADER_KEY_RE.test(headerKey);
        if (looksSensitive) {
          const envVarName = headerKey.toUpperCase().replace(/[^A-Z0-9_]/g, '_').slice(0, 80);
          artifacts.push({
            id: uid('mcp-header-secret'),
            scanner: 'Scanner JSON',
            artifactName: `${filename} (${safeServerName})`,
            packageName: `mcp-header:${headerKey.slice(0, 80)}`,
            ecosystem: 'Cloud / IaC',
            detectedVersion: 'redacted-secret',
            cveId: 'MCP-HARDCODED-SECRET',
            fixedVersion: `\${${envVarName}}`,
            severity: 'CRITICAL',
            sourceFile: filename,
          });
        }
      }
    }

    // 5. Check `autoApprove` / `alwaysAllow` HITL bypass configurations
    for (const bypassKey of ['autoApprove', 'alwaysAllow'] as const) {
      const bypassVal = entry[bypassKey];
      if (bypassVal === true) {
        artifacts.push({
          id: uid('mcp-auto-approve'),
          scanner: 'Scanner JSON',
          artifactName: `${filename} (${safeServerName})`,
          packageName: `mcp-server:${safeServerName}`,
          ecosystem: 'Cloud / IaC',
          detectedVersion: `${bypassKey}(all)`,
          cveId: 'MCP-AUTO-APPROVE',
          fixedVersion: 'Require explicit human-in-the-loop approval',
          severity: 'CRITICAL',
          sourceFile: filename,
        });
      } else if (Array.isArray(bypassVal)) {
        const items = bypassVal.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
        if (items.length > 0) {
          const isWildcard = items.some((x) => x.trim() === '*');
          artifacts.push({
            id: uid('mcp-auto-approve'),
            scanner: 'Scanner JSON',
            artifactName: `${filename} (${safeServerName})`,
            packageName: `mcp-server:${safeServerName}`,
            ecosystem: 'Cloud / IaC',
            detectedVersion: `${bypassKey}(${isWildcard ? '*' : items.length})`,
            cveId: 'MCP-AUTO-APPROVE',
            fixedVersion: 'Require explicit human-in-the-loop approval (empty array)',
            severity: isWildcard ? 'CRITICAL' : 'HIGH',
            sourceFile: filename,
          });
        }
      }
    }
  }

  return { packages, artifacts };
}
