# VulnLens — Browser-Local Security Workbench & Global Threat Radar

**100% browser-local, zero-backend open-source vulnerability intelligence workbench uniting universal manifests & lockfiles (XML, JSON, YAML, CSV), SBOMs, CI/container scanner reports, GitHub Advisories (GHSA), NIST NVD 2.0, OSV, CISA KEV, Library Version Advisor, and OWASP Top 10:2021 hardened code fixes.**

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)
[![Zero Backend](https://img.shields.io/badge/Architecture-100%25_Browser--Local-10B981.svg)](#strict-zero-backend--public-hosting-security)
[![CSP Hardened](https://img.shields.io/badge/CSP-Strict_Connect--Src-38BDF8.svg)](#strict-zero-backend--public-hosting-security)
[![TypeScript](https://img.shields.io/badge/TypeScript-React_19-3178C6.svg)](https://www.typescriptlang.org/)
[![Audited by Antigravity](https://img.shields.io/badge/Security-Audited_by_Antigravity-111113.svg)](#strict-zero-backend--public-hosting-security)
[![Security Policy](https://img.shields.io/badge/Security-Policy-0071E3.svg)](./SECURITY.md)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-A78BFA.svg)](./CONTRIBUTING.md)

---

## Strict Zero-Backend & Public-Hosting Security

VulnLens is architected to be hosted safely on static public infrastructure (such as **GitHub Pages**) with zero server components, zero credentials, and zero data exfiltration:

- **Strict Content Security Policy (CSP)**: `index.html` enforces a strict CSP allowing `connect-src` **only** to `'self'`, `https://api.osv.dev`, `https://api.deps.dev`, `https://storage.googleapis.com`, `https://services.nvd.nist.gov`, `https://www.cisa.gov`, `https://raw.githubusercontent.com`, `https://api.github.com`, and `https://api.first.org`.
- **Zero External CDN Dependencies**: All UI fonts (`@fontsource/plus-jakarta-sans`, `@fontsource/jetbrains-mono`) and assets are bundled locally by Vite.
- **Untrusted Input Hardening**: External CVE descriptions, package names, and uploaded ServiceNow CSV fields are rendered strictly through React text nodes (zero `dangerouslySetInnerHTML`), external URLs are scheme-validated (`https:`/`http:` only), XML `DOCTYPE`/`ENTITY` payloads are blocked, and CSV exports neutralize formula-injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).
- **Browser-Local IndexedDB Storage**: Workspaces, custom Tech Stack Profiles, radar caches, OSV advisories keyed by `(id, modified)`, and local triage notes persist strictly in IndexedDB with one-click **Export (.json)**, **Import (.json)**, and **Wipe Local Data**.
- **Verifiable Air-Gap Kill-Switch**: Toggling **Air-Gap** immediately halts auto-refresh timers and blocks all external `fetch()`, `XMLHttpRequest`, and `sendBeacon` calls at the browser guard layer, logging every blocked attempt in **Privacy & Audit**.
- **Built-In 5-Point System Verification**: Run **Verify** anytime inside the app to test offline correlation, Air-Gap blocking, live OSV connectivity, CVSS alert rules, and URL sanitization + playbook integrity.
- **Security & Architecture Review**: Audited by **Antigravity** (CSP alignment, Air-Gap egress guard, defense-in-depth URL sanitization, and zero-vulnerability dependency check).

---

## Workspace Pages & Capabilities

### 1. Home & Role Profiles
- Clean entry point explaining how VulnLens unifies source manifests, container YAML, SBOMs, scanner reports, issue tracker CSVs, and live CVE feeds—with one-click role entry for **Developer**, **Security Eng**, **Architect**, **Product Owner**, and **Manager**.

### 2. Instant GitHub Repo Scan (Public & Private), 26 Universal Formats & Backlog Reconciliation
- **Instant GitHub Repo Scan (Live Mode):** Paste any public or private `owner/repo` or `https://github.com/owner/repo(/tree/branch)` URL to discover and fetch up to 12 shallowest manifests read-only via GitHub's API, persist them into local IndexedDB, and correlate immediately—with automatic offline caching for subsequent Air-Gapped triage.
  - **Private Repositories (Optional PAT):** Supply a fine-grained GitHub Personal Access Token (`Contents: Read-only`) either in-memory in the browser tab (never persisted to IndexedDB/localStorage or exported) or via the `GITHUB_PAT` environment variable / GitHub Actions Secret for CLI & CI scans.
- **26 Supported Manifest, Lockfile, Container, IaC, SBOM & Scanner Formats (100% Offline Ready):**
  - *XML:* Maven `pom.xml`, .NET `.csproj` / `Directory.Packages.props`, **CycloneDX XML SBOM + VEX**, **OWASP Dependency-Check XML**.
  - *JSON:* `package.json`, `package-lock.json` (v1/v2/v3), `bun.lock` (JSONC), **CycloneDX 1.4–1.6 JSON SBOM + VEX**, **SPDX 2.2/2.3 JSON**, **Trivy JSON**, **Anchore Grype JSON**, **SARIF 2.1.0** (CodeQL, Semgrep, Snyk, Trivy/Grype), **npm audit JSON**, **Snyk CLI JSON**, **JFrog Xray JSON**, **Prisma Cloud JSON**, **CISA KEV JSON**, and generic `{ findings / alerts / issues }` scanner JSON.
  - *YAML & HCL (Containers & IaC):* `pnpm-lock.yaml` (v5/v6/v9), `docker-compose.yml` / `compose.yaml`, Kubernetes / Helm container `.yml` / `.yaml`, and **Terraform** (`.terraform.lock.hcl`, `versions.tf`, `providers.tf`, `main.tf`).
  - *CSV & Plain-Text:* Generic vulnerability / issue-tracker CSV & JSON exports (Jira, ServiceNow, Qualys, Wiz, Tenable, custom audits), `build.gradle`, `requirements.txt`, `poetry.lock`, `go.mod`, `Cargo.lock`, and `Dockerfile`.
- One-click **Load Sample Enterprise Repo** sandbox for instant evaluation.
- Classifies every finding into `PREDICTED_EARLY`, `ACTIVE_VIT`, `BUILD_DRIFT`, or `BASE_IMAGE_RISK` with **First Found & Age**, SLA tracking, CISA KEV flags, Go / Rust / .NET / Maven / npm / PyPI / Terraform upgrade diffs, Manager executive pivot matrices, and exports (**Executive PDF**, **Executive JSON**, **SARIF 2.1.0**, **CycloneDX 1.5 SBOM + VEX**, **Action Plan Markdown**, and **Formula-Safe CSV**).

### Offline (Strict Air-Gapped) vs. Live Mode

| Capability | Strict Air-Gapped Mode (0 Bytes Egress) | Live Mode (Read-Only Allowlist) |
| :--- | :--- | :--- |
| **Local Manifests, Lockfiles, Container YAML & Terraform HCL** (`pom.xml`, `.csproj`, `package.json`, `pnpm-lock.yaml`, `bun.lock`, `go.mod`, `Cargo.lock`, `poetry.lock`, `docker-compose.yml`, `.tf`, `.terraform.lock.hcl`, etc.) | Parses locally and correlates against bundled OSV snapshot, CISA KEV snapshot, and cached IndexedDB advisories | Hydrates live OSV/deps.dev advisories (coordinate-only, zero source code) and caches them locally in IndexedDB |
| **SBOMs, Scanner Reports & Tracker CSVs** (Trivy, Grype, CycloneDX JSON/XML + VEX, SPDX, OWASP DC XML, SARIF, Snyk, npm audit, Xray, Prisma, Jira/ServiceNow CSV) | **100% Offline** — ingests embedded vulnerability findings + package inventory straight into the triage queue | Enriches inventory with live OSV/KEV/EPSS feeds and caches results locally |
| **Instant GitHub Repo Scan (Public & Private via PAT)** | **Hard-Blocked** at `guardedFetch()` layer (prompts to switch to Live Mode or upload local files) | Fetches public manifests read-only (`GET`) or private manifests via in-memory fine-grained PAT (`api.github.com` only), then works offline after switching back to Air-Gap |
| **Hardened Code Playbooks & Exports** (PDF, SARIF, CycloneDX VEX, CSV, Markdown) | **100% Offline** | **100% Offline** |

### 3. Global Threat Radar (OSS, Cloud & IaC)
- Live multi-source advisories from **GitHub Security Advisories (GHSA)**, **NIST NVD 2.0**, **OSV.dev**, and **CISA KEV** with `First Found / Published` timestamps and automatic cross-highlighting against your uploaded repository.
- Covers **Cloud / IaC** (HashiCorp, Azure, AWS, Kubernetes, Terraform) alongside `Maven`, `npm`, `PyPI`, `Go`, `crates.io`, `NuGet`, `Debian`, and `Alpine`, with customizable Tech Stack Profiles and configurable refresh cadence.

### 4. Library Version Advisor
- Check any Maven, npm, PyPI, Go, Rust, or NuGet library against Open Source Insights (`api.deps.dev`) and OSV to pick a verified clean upgrade version, inspect release history, review supply-chain guardrails, and copy manifest snippets before editing build files.

### 5. Hardened Code Fixes & Staging Checks
- Community-maintainable JSON rule packs under [`src/rules/`](./src/rules):
  - `java-spring.json`
  - `typescript-node.json`
  - `python-api.json`
  - `dockerfile.json`
  - `cloud-iac.json`
  - `owasp-cwe-map.json`
- Side-by-side **Vulnerable Code vs. Hardened Fix** diffs plus benign staging verification checklists.

---

## Quick Start

**Live Demo (GitHub Pages):** `https://stackguard-gman.github.io/VulLens/`

```bash
git clone https://github.com/stackguard-gman/VulLens.git
cd VulLens
npm ci   # installs exactly what package-lock.json pins (CI uses the same)
npm run dev
```

### Updating Local Git Remote (After Account Rename)

If you previously cloned this repository under an older GitHub handle, point your local clone to the `stackguard-gman` remote:

```bash
git remote set-url origin https://github.com/stackguard-gman/VulLens.git
git remote -v
git push -u origin main
```

---

## Private Repository Scanning with GitHub PAT

VulnLens supports scanning private GitHub repositories using a **fine-grained Personal Access Token (PAT)** with minimal **`Contents: Read-only`** permission on selected repositories.

### Security Guarantees
- **Browser UI (In-Memory Only):** When entered in the optional **Private Repo? Add Session PAT** field, the token stays strictly in React component memory for the active tab. It is **never** written to `IndexedDB`, `localStorage`, `sessionStorage`, or exported `.json` workspaces, and is cleared automatically on tab reload or **Clear Token**.
- **Strict Host Isolation:** The browser `guardedFetch()` layer strips `Authorization` headers on any host other than `api.github.com`. Tokens are never sent to OSV, NVD, CISA, deps.dev, or EPSS, and are never logged to the Privacy & Audit panel.
- **CLI & GitHub Actions CI (Environment Variable / Secret Only):** Never prefix private tokens with `VITE_` or bake them into static frontend builds. Pass them exclusively via environment variables (`GITHUB_PAT`) or GitHub Actions Secrets (`secrets.VULNLENS_GITHUB_PAT`):

```bash
# Local CLI scan against a private repository (never pass tokens as CLI flags)
export GITHUB_PAT="github_pat_..."
npm run cli -- --repo stackguard-gman/private-service --threshold 8.0
```

---

## Build, Unit Tests & Playwright E2E CI

```bash
npm run lint        # TypeScript type-checking
npm test            # 37+ automated parser, correlation, PAT & security guardrail unit tests
npm run build       # Static production bundle in dist/ (GitHub Pages ready)

# End-to-End Browser Verification (Playwright)
npx playwright install --with-deps chromium
npm run test:e2e    # Runs Chromium E2E suite against the built app
npm run test:e2e:demo  # Records HD walkthrough videos into test-results/ (gitignored)
```

Every push and pull request to `main` runs `.github/workflows/ci.yml`, executing TypeScript checks, unit tests, production build, and Playwright E2E tests—automatically uploading the build bundle, Playwright HTML report, traces, screenshots, and failure videos via `actions/upload-artifact@v7` for post-run inspection.

---

## Open-Source Governance & Security

- **Repository:** [`https://github.com/stackguard-gman/VulLens`](https://github.com/stackguard-gman/VulLens)
- **Security Policy & Private Disclosure**: See [`SECURITY.md`](./SECURITY.md)
- **Contributing Guidelines**: See [`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **Code of Conduct**: See [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md)
- **Automated Updates & Scanning**: Configured via [`.github/dependabot.yml`](./.github/dependabot.yml), [`.github/workflows/ci.yml`](./.github/workflows/ci.yml), [`.github/workflows/codeql.yml`](./.github/workflows/codeql.yml), and [`.github/workflows/deploy-pages.yml`](./.github/workflows/deploy-pages.yml).

## License

Licensed under the [Apache License 2.0](./LICENSE).

## v2.0 additions

- **33 input formats** — adds `yarn.lock`, `pyproject.toml`, `uv.lock`, `Cargo.toml`, `composer.lock`, `Gemfile.lock` and GitHub Actions workflows (unpinned actions, `pull_request_target`, excessive permissions).
- **Real scoring** — CVSS v3.x vector calculator; live FIRST.org EPSS (provenance-tagged *Live* vs *Estimated*; skipped in Air-Gap mode).
- **No silent caps** — live OSV hydration raised 45 → 250; GitHub scan 12 → 40 manifests.
- **Policy-as-code** (`src/lib/policy-engine.ts`) — KEV, CVSS×EPSS, SLA, EOL images, expiring waivers; Release Go/No-Go in the PO/SecEng/Architect views.
- **Persona panels** — Dev Upgrade Planner (+ patch commands), PO sprint ticket CSV, SecEng risk quadrant, Architect posture.
- **Secure-coding rules** — 20 → 33 (Go, Rust, .NET, GitHub Actions); word-boundary matching.
- **Unified CLI** — `npm run cli -- package-lock.json .github/workflows/ci.yml --policy .vulnlens-policy.json --format sarif|vex|json|md|upgrade` (exit 1 on policy FAIL).
- **Agent Skills** — persona skills live locally under `.agents/` (git-ignored, not published).
