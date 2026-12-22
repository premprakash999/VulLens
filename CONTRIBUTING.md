# Contributing to VulnLens

Thank you for helping make **VulnLens** stronger for the AppSec and engineering community.

## Non-Negotiable Architecture Invariants

Every pull request must preserve VulnLens's core privacy guarantees:

1. **100% Client-Side & Zero Backend**: Do not add backend servers, databases, authentication flows, or server-side proxies.
2. **Zero Telemetry & Zero Credentials**: Do not introduce analytics SDKs, third-party tracking scripts, or API keys.
3. **Strict Air-Gap Enforcement**: Any outbound HTTP call must route through `guardedFetch()` in `src/lib/network-guard.ts` and be strictly blocked in `AIR_GAPPED` mode.
4. **Coordinate-Only OSV Queries**: Never transmit filenames, raw manifest contents, ServiceNow VIT dumps, or source code to external endpoints.

## High-Impact Ways to Contribute

### 1. Add Secure Coding Rules (`src/rules/*.json`)
Rules are stored in standalone JSON files under `src/rules/` so AppSec engineers can contribute without touching React UI code:
- `src/rules/java-spring.json`
- `src/rules/typescript-node.json`
- `src/rules/dockerfile.json`
- `src/rules/owasp-cwe-map.json`

Each rule entry should include:
- A unique `id`, `language`, `framework`, `cweId`, `owaspId`, and `severity`
- `relatedPackages` and `relatedCves` for automatic linking from the Triage Dashboard
- Clear, minimal, realistic `vulnerableCode` and `remediatedCode` examples
- An actionable `remediationChecklist` and optional `manifestUpgrade` snippet

### 2. Add Manifest or Scanner Parsers (`src/lib/parsers.ts`)
When adding a new manifest format (e.g., `go.mod`, `Cargo.lock`, CycloneDX SBOM) or scanner export (e.g., Trivy, Wiz, Qualys):
- Update `SourceFileType` in `src/types/vulnlens.ts`
- Add auto-detection in `detectSourceFileType()`
- Clearly distinguish `runtime` vs. `dev` dependencies whenever supported by the format
- Ensure parsing handles malformed or partial pasted snippets gracefully without crashing the UI

## Branching & Pull Request Policy

- **Never commit, push, or merge directly to `main`.**
- Always create a dedicated branch from `main` using a descriptive prefix (`feat/...`, `fix/...`, `docs/...`, `chore/...`, or `security/...`).
- Open a **Pull Request** targeting `main` and wait for all required GitHub Actions checks (`Build Rust/WASM + React Workbench` and `Predictive OSV + CISA KEV Scan`) and review approval before merging.

## Local Development Workflow

```bash
# Always start from a new branch (never commit directly to main)
git checkout main
git pull origin main
git checkout -b feat/your-change-name

# Install dependencies exactly as pinned in package-lock.json (CI uses the same command)
npm ci
# Changing dependencies? Use `npm install <pkg>` and commit the updated package-lock.json.

# Run development server
npm run dev

# Verify TypeScript types and production bundle before opening a PR
npm run lint
npm run build

# Push your branch and open a Pull Request targeting main
git push -u origin feat/your-change-name
```

## Pull Request Checklist

- [ ] `npm run lint` passes with zero TypeScript errors
- [ ] `npm run build` succeeds cleanly
- [ ] Verified in both **Strict Air-Gapped Mode** and **Live OSV Lookup Mode**
- [ ] No external trackers, API keys, or raw HTML injection (`dangerouslySetInnerHTML`) introduced
- [ ] Updated `README.md` if adding new supported file formats or rule packs
