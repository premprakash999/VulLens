# Changelog

All notable changes to **VulnLens** are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Tagged releases (`vX.Y.Z`) automatically publish a self-contained offline bundle, CycloneDX SBOM, hardened GHCR container image, and signed GitHub build-provenance attestations (`gh attestation verify vulnlens-offline-bundle.tgz -R stackguard-gman/VulLens`).

## [2.0.0] — 2026-12-23

### Added
- **Universal 33-Format Ingestion Engine** (`src/lib/parsers/*`) covering ecosystems across npm/yarn/pnpm, Python (`requirements.txt`, `Pipfile.lock`, `poetry.lock`, `pyproject.toml`, `uv.lock`), JVM (`pom.xml`, Gradle), Go, Rust (`Cargo.lock`, `Cargo.toml`), PHP (`composer.lock`), Ruby (`Gemfile.lock`), .NET, Dockerfiles, Kubernetes/Compose YAML, Terraform HCL, GitHub Actions workflows, CycloneDX/SPDX SBOMs, Trivy/Grype/JFrog/Prisma reports, and ServiceNow CSV backlogs.
- **Offline Bundle & Hardened Docker Image**: Zero-dependency localhost static server (`scripts/serve.mjs`), non-root unprivileged Nginx container (`Dockerfile`, `nginx.conf`) enforcing real HTTP security headers (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, strict CSP), and automated GHCR + provenance release workflow.
- **Policy-as-Code & Persona Workbench**: Interactive Policy Gate editor (`.vulnlens-policy.json`), real CVSS v3.x vector calculator, live FIRST.org EPSS hydration, VEX justification & waiver expiry workflows, bulk triage bar, Dev Upgrade Planner, PO Sprint Ticket CSV export, and unified Node CLI (`npm run cli`).
- **Production Resilience & Quality Gates**: IndexedDB optimistic revision locking, 3-way multi-tab `BroadcastChannel` sync, bounded OSV advisory cache, transient retry backoff over the Air-Gap egress guard, lazy PDF chunk isolation, gzipped bundle-size budgets (`npm run size`), Node test coverage gates (`npm run test:coverage`), and `@axe-core/playwright` WCAG A/AA accessibility gates.
