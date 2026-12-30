# VulnLens — Browser-Local Security Workbench & Global Threat Radar

**100% browser-local, zero-backend open-source vulnerability intelligence workbench uniting 33 universal manifest/lockfile/IaC/SBOM/scanner formats, GitHub Advisories (GHSA), NIST NVD 2.0, OSV.dev, CISA KEV, FIRST.org EPSS, Policy-as-Code, Library Version Advisor, and OWASP Top 10 hardened code fixes.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Zero Backend](https://img.shields.io/badge/Architecture-100%25_Browser--Local-10B981.svg)](#strict-zero-backend--public-hosting-security)
[![CSP Hardened](https://img.shields.io/badge/CSP-Strict_Connect--Src-38BDF8.svg)](#strict-zero-backend--public-hosting-security)
[![Formats](https://img.shields.io/badge/Formats-33_Ecosystems_%26_SBOMs-F59E0B.svg)](#supported-33-input-formats)
[![TypeScript](https://img.shields.io/badge/TypeScript-React_19_%2B_Rust_WASM-3178C6.svg)](https://www.typescriptlang.org/)
[![Security Policy](https://img.shields.io/badge/Security-Policy-0071E3.svg)](./SECURITY.md)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/stackguard-gman/VulLens/badge)](https://scorecard.dev/viewer/?uri=github.com/stackguard-gman/VulLens)

**Live Workbench (GitHub Pages):** https://stackguard-gman.github.io/VulLens/

---

## Run Anywhere (5 Ways to Use VulnLens)

VulnLens is built so security teams and developers can either use the hosted static demo or download and run it **100% locally / air-gapped** with full HTTP security headers and zero telemetry.

### 1. Download Verified Offline Bundle (Zero Build Toolchain Needed)

Every tagged release publishes `vulnlens-offline-bundle.tgz`, a CycloneDX SBOM (`vulnlens-sbom.cdx.json`), `SHA256SUMS`, and signed GitHub build-provenance attestations:

```bash
# Download the latest offline bundle and verify cryptographic build provenance + checksums
gh release download --repo stackguard-gman/VulLens -p "vulnlens-offline-bundle.tgz" -p "SHA256SUMS"
gh attestation verify vulnlens-offline-bundle.tgz --repo stackguard-gman/VulLens
grep vulnlens-offline-bundle.tgz SHA256SUMS | sha256sum -c -

# Extract and start the zero-dependency localhost server (binds to 127.0.0.1:8080 with full security headers)
mkdir vulnlens-offline && tar -xzf vulnlens-offline-bundle.tgz -C vulnlens-offline
node vulnlens-offline/serve.mjs vulnlens-offline 8080
```

### 2. Hardened Non-Root Docker Container (Full HTTP Security Headers)

Unlike GitHub Pages (which cannot send custom HTTP response headers), the official container runs `nginxinc/nginx-unprivileged` as non-root `UID 101` and serves real `Content-Security-Policy: ... worker-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cross-Origin-Opener-Policy: same-origin` headers:

```bash
# Run from local Dockerfile (or pull ghcr.io/stackguard-gman/vullens:latest on tagged releases)
docker build -t vulnlens .
docker run --rm -p 127.0.0.1:8080:8080 --read-only --tmpfs /tmp:rw,noexec,nosuid --tmpfs /var/cache/nginx:rw,noexec,nosuid --tmpfs /var/run:rw,noexec,nosuid vulnlens
```

### 3. Clone & Run Locally (Full Dev + Rust/WASM Toolchain)

```bash
git clone https://github.com/stackguard-gman/VulLens.git
cd VulLens
npm ci                  # installs exact pinned dependencies from package-lock.json
npm run dev             # local dev workbench on http://localhost:3000
npm run build:offline   # builds portable relative bundle into dist/
npm run serve           # serves dist/ on http://127.0.0.1:8080 with hardened HTTP headers
```

### 4. Unified Headless CLI & CI Policy Gate

Run the exact same 33-format parser, OSV/KEV/EPSS correlation, and policy-as-code engine in CI or local terminals:

```bash
# Scan an entire repository tree against your policy gate (exits 1 on FAIL)
npm run cli -- --root . --policy .vulnlens-policy.json --format md

# Export SARIF v2.1.0, CycloneDX 1.6 AI-BOM + VEX, JSON, or an actionable upgrade script
npm run cli -- --root . --format sarif --out results.sarif
npm run cli -- --root . --format vex --triage triage-notes.json --out bom-vex.cdx.json
npm run cli -- --root . --format upgrade

# Offline / Air-Gapped scan using bundled KEV & high-signal advisories only
npm run cli -- --root . --offline

# Agentic AI app: add OWASP AIVSS v1.0 scores and fail when AIVSS reaches 9.0
npm run cli -- --root . --agentic-profile "AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W" --aivss-threshold 9.0

# Scan a remote public or private GitHub repo (never pass PATs on the command line)
GITHUB_PAT="ghp_..." npm run cli -- --repo owner/private-repo --threshold 8.0
```

### 5. Official Reusable GitHub Action (+ SARIF Code Scanning)

Drop VulnLens directly into any repository workflow with zero `npm install` overhead:

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
  - uses: stackguard-gman/VulLens@v2.2.0
    with:
      root: '.'
      policy: '.vulnlens-policy.json'
      # Optional, for agentic AI apps: OWASP AIVSS v1.0 profile and gate
      # agentic-profile: 'AIVSS:1.0/LC:I/CP:C/AP:C/RH:N/ES:W'
      # aivss-threshold: '9.0'
      upload-sarif: 'true'
      fail-on-violation: 'true'
```

---

## Role-Tailored Capabilities

| Persona | Dedicated Workbench Views & Exports |
| --- | --- |
| **Developer** | Copy-pasteable Upgrade Planner commands (`npm`, `pip`, `cargo`, `go`, `mvn`), transitive vs. direct dependency grouping, Library Version Advisor, and 33 OWASP Top 10 hardened code-fix playbooks. |
| **Security Engineer** | Real CVSS v3.x vector calculator, live FIRST.org EPSS (*Live* vs. *Estimated* provenance badges), CISA KEV correlation, CVSS × EPSS exploitability quadrant, bulk triage + CycloneDX VEX justification & waiver expiry, SARIF export. |
| **Architect** | Ecosystem exposure breakdown, base-image EOL detection, GitHub Actions supply-chain workflow auditing (unpinned tags, `pull_request_target`, `write-all`), Air-Gap egress verification. |
| **Product Owner** | Release Go / Warn / No-Go Policy Gate editor (`.vulnlens-policy.json`), SLA breach tracking, one-click Jira / ServiceNow Sprint Ticket CSV export, and backlog reconciliation. |
| **Engineering Manager** | Executive PDF & Markdown posture reports, open vs. mitigated risk summary, waiver-expiry governance, and cross-ecosystem remediation effort visibility. |

---

## Supported 33 Input Formats

- **JavaScript / TypeScript:** `package.json`, `package-lock.json` (v1/v2/v3), `npm-shrinkwrap.json`, `yarn.lock` (Classic & Berry), `pnpm-lock.yaml`
- **Python:** `requirements.txt` (Rust/WASM accelerated), `Pipfile.lock`, `poetry.lock`, `pyproject.toml` (PEP 621 & Poetry), `uv.lock`
- **JVM:** Maven `pom.xml` (property interpolation, Rust/WASM accelerated), `build.gradle` / `build.gradle.kts`, `gradle.lockfile`
- **Rust, Go, PHP, Ruby, .NET:** `Cargo.lock`, `Cargo.toml`, `go.mod`, `go.sum`, `composer.lock`, `Gemfile.lock`, `packages.lock.json`, `.csproj` / `Directory.Packages.props`
- **Containers, Cloud & CI Supply Chain:** `Dockerfile` (multi-stage + `ARG`, Rust/WASM accelerated), `docker-compose.yml` / Kubernetes / Helm YAML, Terraform HCL (`.terraform.lock.hcl`, `versions.tf`, `main.tf`), GitHub Actions workflows (`.github/workflows/*.yml`)
- **SBOMs, Scanners & Enterprise Backlogs:** CycloneDX JSON/XML, SPDX JSON/tag-value, Trivy JSON, Grype JSON, JFrog Xray JSON/CSV, Prisma Cloud CSV, ServiceNow Vulnerability Response CSV

---

## Strict Zero-Backend & Public-Hosting Security

- **Strict Content Security Policy (CSP):** `index.html`, `nginx.conf`, and `scripts/serve.mjs` enforce `script-src 'self' 'wasm-unsafe-eval'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`, and restrict `connect-src` exclusively to `'self'`, `api.osv.dev`, `api.deps.dev`, `storage.googleapis.com`, `services.nvd.nist.gov`, `www.cisa.gov`, `raw.githubusercontent.com`, `api.github.com`, and `api.first.org`.
- **Verifiable Air-Gap Kill-Switch:** Toggling **Air-Gap** halts background timers and hard-blocks external `fetch()`, `XMLHttpRequest`, and `sendBeacon` calls at the browser egress guard, logging every blocked attempt in **Privacy & Air-Gap Audit**.
- **GitHub PAT Isolation:** Optional PATs are held only in volatile in-memory React state (`autocomplete="off"`, never written to `localStorage` or `IndexedDB`) and transmitted strictly over HTTPS to `https://api.github.com` (verified by unit and E2E tests).
- **Untrusted Input Hardening:** Zero `dangerouslySetInnerHTML` or `eval` (enforced by Biome in CI), XML `DOCTYPE`/`ENTITY` rejection, prototype-pollution key stripping on JSON/WASM boundaries, scheme-validated external links (`https:`/`http:` only), and CSV formula-injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Multi-Tab Safe Local Persistence:** Scoped IndexedDB storage with monotonic revision locking, 3-way `BroadcastChannel` settings merge, bounded LRU advisory cache pruning, and sticky non-destructive error banners on schema or quota faults.

---

## Quality, Accessibility & Supply-Chain Verification

```bash
npm run lint            # TypeScript strict type-check + Biome security & lint rules (0 warnings)
npm run test:coverage   # Node unit & fake-indexeddb persistence suite with coverage gate
cargo test --locked --manifest-path rust-engine/Cargo.toml
npm audit --audit-level=high
npm run scan:ci         # VulnLens self-scan (manifests + GitHub Actions workflows)
npm run build && npm run size   # Production build + gzipped first-load & lazy-chunk budget gate
npm run test:e2e        # Playwright E2E + @axe-core/playwright WCAG 2.1 A/AA accessibility gate
```

## Governance & License

- **Security Vulnerabilities:** See [SECURITY.md](./SECURITY.md) for GitHub Private Vulnerability Reporting and SLA timelines.
- **Contributing & Code of Conduct:** See [CONTRIBUTING.md](./CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md).
- **Changelog:** See [CHANGELOG.md](./CHANGELOG.md).
- **License:** [Apache License 2.0](./LICENSE).
