import type { ParsedPackage } from '@/src/types/vulnlens';

export interface WasmEngineInfo {
  runtime: 'RUST_WASM' | 'TYPESCRIPT_NATIVE';
  version: string;
  detail: string;
}

interface VulnLensWasmModule {
  default: () => Promise<void>;
  engine_version_wasm: () => string;
  compare_semver_wasm: (a: string, b: string) => number;
  parse_pom_xml_wasm: (content: string, filename: string) => string;
  parse_requirements_txt_wasm: (content: string, filename: string) => string;
  parse_dockerfile_wasm: (content: string, filename: string) => string;
}

let loadedWasm: VulnLensWasmModule | null = null;
let engineInfo: WasmEngineInfo = {
  runtime: 'TYPESCRIPT_NATIVE',
  version: 'TypeScript Core (WASM ready)',
  detail:
    'Rust/WASM crate is ready under rust-engine/. Runs via Rust WASM automatically when compiled with `npm run build:wasm` or GitHub Actions CI.',
};

declare const __VULNLENS_WASM_AVAILABLE__: boolean | undefined;

/**
 * Attempts to dynamically load the compiled Rust WebAssembly bundle from wasm/vulnlens_wasm.js
 * when built by CI (`wasm-pack build --target web --out-dir ../public/wasm`).
 * Falls back cleanly with zero 404 network probes when compiled WASM is absent.
 */
export async function initRustWasmEngine(): Promise<WasmEngineInfo> {
  if (loadedWasm) return engineInfo;
  if (typeof window === 'undefined') return engineInfo;
  if (typeof __VULNLENS_WASM_AVAILABLE__ !== 'undefined' && !__VULNLENS_WASM_AVAILABLE__) {
    return engineInfo;
  }

  try {
    const wasmJsUrl = new URL('wasm/vulnlens_wasm.js', document.baseURI).href;
    // Dynamic runtime import bypasses Vite static bundling when /public/wasm is built by CI
    const mod = (await import(/* @vite-ignore */ wasmJsUrl)) as unknown as VulnLensWasmModule;
    if (typeof mod?.default === 'function') {
      await mod.default();
      loadedWasm = mod;
      const ver =
        typeof mod.engine_version_wasm === 'function'
          ? mod.engine_version_wasm()
          : 'vulnlens-rust-wasm';
      engineInfo = {
        runtime: 'RUST_WASM',
        version: ver,
        detail: 'Running native compiled Rust WebAssembly parser & SemVer core in-browser.',
      };
    }
  } catch {
    // Expected when rustc/wasm-pack has not built public/wasm yet; TypeScript engine handles seamlessly
  }

  return engineInfo;
}

export function getActiveEngineInfo(): WasmEngineInfo {
  return engineInfo;
}

const FORBIDDEN_JSON_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_WASM_PACKAGES = 10_000;
const VALID_ECOSYSTEMS = new Set<ParsedPackage['ecosystem']>([
  'Maven',
  'npm',
  'PyPI',
  'Docker',
  'Go',
  'crates.io',
  'NuGet',
  'Debian',
  'Alpine',
  'Cloud / IaC',
]);

/**
 * Safely parses and validates untrusted JSON returned across the JS <-> WASM boundary.
 * Strips prototype-polluting keys, caps total records, and enforces ParsedPackage shape.
 */
export function parseSafeWasmPackageArray(rawJson: string): ParsedPackage[] | null {
  if (typeof rawJson !== 'string' || rawJson.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson, (key, value) =>
      FORBIDDEN_JSON_KEYS.has(key) ? undefined : value
    );
  } catch {
    return null;
  }

  if (!Array.isArray(parsed)) return null;

  const validated: ParsedPackage[] = [];
  const limit = Math.min(parsed.length, MAX_WASM_PACKAGES);
  for (let i = 0; i < limit; i++) {
    const item = parsed[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    if (
      typeof rec.name !== 'string' ||
      rec.name.trim().length === 0 ||
      typeof rec.version !== 'string' ||
      typeof rec.ecosystem !== 'string' ||
      !VALID_ECOSYSTEMS.has(rec.ecosystem as ParsedPackage['ecosystem']) ||
      typeof rec.sourceFile !== 'string' ||
      typeof rec.sourceType !== 'string'
    ) {
      continue;
    }

    const scope: ParsedPackage['scope'] = rec.scope === 'dev' ? 'dev' : 'runtime';
    const pkg: ParsedPackage = {
      id:
        typeof rec.id === 'string' && rec.id.trim().length > 0
          ? rec.id
          : `${rec.ecosystem}:${rec.name}:${rec.version}:${i}`,
      ecosystem: rec.ecosystem as ParsedPackage['ecosystem'],
      name: rec.name.slice(0, 260),
      version: rec.version.slice(0, 128),
      scope,
      sourceFile: rec.sourceFile.slice(0, 260),
      sourceType: rec.sourceType as ParsedPackage['sourceType'],
    };

    if (typeof rec.rawVersion === 'string') {
      pkg.rawVersion = rec.rawVersion.slice(0, 128);
    }
    if (typeof rec.lineNumber === 'number' && Number.isFinite(rec.lineNumber) && rec.lineNumber > 0) {
      pkg.lineNumber = Math.floor(rec.lineNumber);
    }
    if (typeof rec.resolvedFromProperty === 'string') {
      pkg.resolvedFromProperty = rec.resolvedFromProperty.slice(0, 128);
    }
    if (typeof rec.stageName === 'string') {
      pkg.stageName = rec.stageName.slice(0, 128);
    }

    validated.push(pkg);
  }

  return validated;
}

export function tryParsePomWithWasm(content: string, filename: string): ParsedPackage[] | null {
  if (!loadedWasm) return null;
  try {
    return parseSafeWasmPackageArray(loadedWasm.parse_pom_xml_wasm(content, filename));
  } catch {
    return null;
  }
}

export function tryParseRequirementsWithWasm(
  content: string,
  filename: string
): ParsedPackage[] | null {
  if (!loadedWasm) return null;
  try {
    return parseSafeWasmPackageArray(loadedWasm.parse_requirements_txt_wasm(content, filename));
  } catch {
    return null;
  }
}

export function tryParseDockerfileWithWasm(content: string, filename: string): ParsedPackage[] | null {
  if (!loadedWasm) return null;
  try {
    return parseSafeWasmPackageArray(loadedWasm.parse_dockerfile_wasm(content, filename));
  } catch {
    return null;
  }
}
