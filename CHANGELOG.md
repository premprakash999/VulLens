# Changelog

All notable changes to **VulnLens** are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Tagged releases (`vX.Y.Z`) automatically publish a self-contained offline bundle, CycloneDX SBOM, `THIRD_PARTY_NOTICES.md`, hardened GHCR container image, and signed GitHub build-provenance attestations (`gh attestation verify vulnlens-offline-bundle.tgz -R stackguard-gman/VulLens`).

## [2.0.0] — 2026-12-23

### Added
- **Universal 33-Format Ingestion Engine & Formal Plugin Contract** (`src/lib/parsers/*`, `src/lib/parser-registry.ts`): Supports npm/yarn/pnpm/bun, Python (`requirements.txt`, `Pipfile.lock`, `poetry.lock`, `pyproject.toml`, `uv.lock`), JVM (`pom.xml`, Gradle), Go, Rust (`Cargo.lock`, `Cargo.toml`), PHP (`composer.lock`), Ruby (`Gemfile.lock`), .NET, Dockerfiles, Kubernetes/Compose YAML, Terraform HCL, GitHub Actions workflows, CycloneDX/SPDX SBOMs, Trivy/Grype/JFrog/Prisma reports, and ServiceNow CSV backlogs—verified by a 1,650-case seeded fuzz/ReDoS property suite and multi-scanner precision/recall benchmark corpus.
- **Off-Main-Thread Web Worker Parsing** (`src/lib/parser.worker.ts`, `src/lib/parser-worker-client.ts`): Executes multi-manifest parsing in a dedicated ES module Web Worker with timeout/AbortSignal handling, chunked fallback, and explicit `worker-src 'self'` CSP enforcement.
- **Scan History, Posture Diff Engine & Waiver Governance** (`src/lib/scan-history.ts`, IndexedDB v4 `scan_history`): Bounded 50-entry local scan history with consecutive-posture coalescing, `+New / −Fixed / Persistent` CVE diffs, and Engineering Manager trend + expiring-waiver alerts.
- **Official Reusable GitHub Action (`action.yml`) & Unified CLI**: Zero-install composite action with SHA-pinned dependencies, env-isolated shell inputs, `--out-sarif` + GitHub Code Scanning upload, and `$GITHUB_STEP_SUMMARY` reporting.
- **Offline Bundle & Hardened Non-Root Docker Image**: Zero-dependency localhost static server (`scripts/serve.mjs`), non-root `nginxinc/nginx-unprivileged` container (`Dockerfile`, `nginx.conf`) serving real HTTP security headers (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, strict CSP), and automated GHCR + provenance release pipeline.
- **Supply-Chain, Policy-as-Code & Quality Gates**: OpenSSF Scorecard SARIF workflow, PR Dependency Review, automated runtime SPDX license compliance gate (`npm run licenses`), Docker Dependabot updates, interactive Policy Gate editor (`.vulnlens-policy.json`), real CVSS v3.x calculator, live FIRST.org EPSS, bulk triage & CycloneDX VEX justification/waivers, 3-way multi-tab IndexedDB sync, gzipped bundle-size budgets (`npm run size`), Node test coverage gates (`npm run test:coverage`), and `@axe-core/playwright` WCAG 2.1 A/AA accessibility gates.
