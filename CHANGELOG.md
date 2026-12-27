# Changelog

All notable changes to **VulnLens** are documented here following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Tagged releases (`vX.Y.Z`) automatically publish a self-contained offline bundle, CycloneDX SBOM, `THIRD_PARTY_NOTICES.md`, hardened GHCR container image, and signed GitHub build-provenance attestations (`gh attestation verify vulnlens-offline-bundle.tgz -R stackguard-gman/VulLens`).

## [2.2.0] — 2026-12-26

### Added & Aligned (OWASP 2025/2026 & AI/MCP)
- **OWASP Top 10:2025, ASVS 5.0 & Dual LLM/Agentic Taxonomies** (`src/rules/owasp-cwe-map.json`, `src/rules/agentic-ai.json`, `src/lib/aivss.ts`): Migrated CWE mappings to OWASP Top 10:2025 and ASVS 5.0, added `owaspLlmId` (`LLM01:2025`–`LLM10:2025`) & `owaspAsiId` (`ASI01`–`ASI10`) on secure coding rules, added dynamic AIVSS ASI category derivation (`ASI02`/`ASI03`/`ASI04`/`ASI07`/`ASI09`), and added the `MCP-INSECURE-TRANSPORT` rule.
- **Hardened MCP Detection, Auditing & Policy Gates** (`src/lib/parsers/detect.ts`, `src/lib/parsers/mcp-config.ts`, `src/lib/policy-engine.ts`): Auto-detects VS Code `"servers"` MCP configs; audits `docker run` risks, unpinned `bunx`/`pnpx`/`pipx`/`deno run -A`, shell wrappers, hardcoded secrets in HTTP `headers` (redacted), and `autoApprove`/`alwaysAllow` HITL bypasses (`MCP-AUTO-APPROVE`); adds optional `blockOnMcpSecrets`, `blockOnUnpinnedMcp`, and `blockOnInsecureMcpTransport` policy gates.
- **2026 AI Package Coverage & CycloneDX 1.6 AI-BOM** (`src/data/agentic-packages.ts`, `src/lib/exporters.ts`): Added Rust (`rig-core`, `rmcp`, `async-openai`, `qdrant-client`) and 12 2025–2026 agentic/A2A/vector SDKs; upgraded CycloneDX export from `1.5` to **`1.6`** with AI-BOM component tags and AIVSS ratings.

### Improved (Persona UX Simplification)
- **Streamlined Developer → Security Engineer Workflows**: Compact single-line opt-in `AgenticProfilePanel` when 0 AI packages are detected, sleeker `AlertSummaryBar`, 1-click `Fix Plan` CTA for Developers, role-aware primary export button (`dev`: Action Plan `.md`, `seceng`: SARIF 2.1.0, `manager`/`po`/`architect`: Executive PDF) with zero duplicate dropdown item, developer-first `FindingDetailDrawer` layout, auto-hidden empty ServiceNow filter dropdowns, and clickable SecEng/Architect insight drilldowns.

### Security Hardening
- **Air-Gap Import Preservation**: `sanitizeImportedWorkspace` fails closed to `AIR_GAPPED`, and active Air-Gapped sessions are never silently downgraded to `LIVE_OSV` on workspace import.
- **Defense-in-Depth**: Repeated `Content-Security-Policy` in Nginx `/assets/` location, stripped `Authorization` on `Request` objects for non-`api.github.com` hosts, and enforced global `..`/`%2e` path-traversal rejection + HTTP method restrictions across all allowlisted feed hosts.

## [2.1.0] — 2026-12-26

### Added
- **OWASP AIVSS v1.0 End-to-End Risk Scoring** (`src/lib/aivss.ts`, `AgenticProfilePanel.tsx`, `RepoFindingsTable.tsx`, `FindingDetailDrawer.tsx`, `policy-engine.ts`, `exporters.ts`): Full agentic AI context profiling (`LC`/`CP`/`AP`/`RH`/`ES` metrics with automatic AI framework detection), side-by-side CVSS + AIVSS badges and sorting in the Repo Findings Table, detailed AIVSS v1.0 breakdown cards in the Finding Detail Drawer, `Max AIVSS` threshold enforcement in the Policy Gate (`.vulnlens-policy.json`), and AIVSS metadata across SARIF 2.1.0, CSV, and Markdown Remediation Action Plan exports.
- **FIRST CVSS v4.0 MacroVector Scoring Engine** (`src/lib/cvss.ts`, `src/data/cvss4-macrovector.ts`): Exact client-side CVSS v4.0 calculation alongside CVSS v3.x with source transparency badges.
- **Copy-Ready Fix Plan & Ecosystem Upgrade Planner** (`src/components/workbench/FixPlanPanel.tsx`, `src/components/workbench/FixSuggestion.tsx`, `src/lib/upgrade-planner.ts`): Consolidated remediation steps with copyable CLI commands, Ticket CSV export, and manifest diffs.
- **OWASP Agentic AI Rules & MCP Config Security Audit** (`src/rules/agentic-ai.json`, `src/lib/parsers/mcp-config.ts`): 6 OWASP Agentic AI secure coding rules in the Comparator plus automatic Model Context Protocol (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`) configuration auditing (`MCP-UNPINNED-NPX`, `MCP-HARDCODED-SECRET`, `MCP-INSECURE-TRANSPORT`, `MCP-EXCESSIVE-SCOPE`).

### Changed & Hardened
- **Bundle Headroom & Accessibility**: Lazy-loaded `RoleWorkbenchView` (reclaiming ~36 kB gzip initial JS headroom), expanded `@axe-core/playwright` WCAG 2.1 A/AA coverage across Home, Repo Queue, Finding Detail Drawer, Agentic Profile, and Upload & Settings, and pinned `"engines": { "node": ">=22.8.0" }`.
- **Container & CI Modernization**: Updated Docker base images to `node:26-alpine` and `nginxinc/nginx-unprivileged:1.31-alpine`, modernized CI templates to `actions/checkout@v6` + `actions/setup-node@v6`, and hardened live-site smoke checks against unauthenticated third-party API rate limits.

## [2.0.0] — 2026-12-23

### Added
- **Universal 33-Format Ingestion Engine & Formal Plugin Contract** (`src/lib/parsers/*`, `src/lib/parser-registry.ts`): Supports npm/yarn/pnpm/bun, Python (`requirements.txt`, `Pipfile.lock`, `poetry.lock`, `pyproject.toml`, `uv.lock`), JVM (`pom.xml`, Gradle), Go, Rust (`Cargo.lock`, `Cargo.toml`), PHP (`composer.lock`), Ruby (`Gemfile.lock`), .NET, Dockerfiles, Kubernetes/Compose YAML, Terraform HCL, GitHub Actions workflows, CycloneDX/SPDX SBOMs, Trivy/Grype/JFrog/Prisma reports, and ServiceNow CSV backlogs—verified by a 1,650-case seeded fuzz/ReDoS property suite and multi-scanner precision/recall benchmark corpus.
- **Off-Main-Thread Web Worker Parsing** (`src/lib/parser.worker.ts`, `src/lib/parser-worker-client.ts`): Executes multi-manifest parsing in a dedicated ES module Web Worker with timeout/AbortSignal handling, chunked fallback, and explicit `worker-src 'self'` CSP enforcement.
- **Scan History, Posture Diff Engine & Waiver Governance** (`src/lib/scan-history.ts`, IndexedDB v4 `scan_history`): Bounded 50-entry local scan history with consecutive-posture coalescing, `+New / −Fixed / Persistent` CVE diffs, and Engineering Manager trend + expiring-waiver alerts.
- **Official Reusable GitHub Action (`action.yml`) & Unified CLI**: Zero-install composite action with SHA-pinned dependencies, env-isolated shell inputs, `--out-sarif` + GitHub Code Scanning upload, and `$GITHUB_STEP_SUMMARY` reporting.
- **Offline Bundle & Hardened Non-Root Docker Image**: Zero-dependency localhost static server (`scripts/serve.mjs`), non-root `nginxinc/nginx-unprivileged` container (`Dockerfile`, `nginx.conf`) serving real HTTP security headers (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, `nosniff`, strict CSP), and automated GHCR + provenance release pipeline.
- **Supply-Chain, Policy-as-Code & Quality Gates**: OpenSSF Scorecard SARIF workflow, PR Dependency Review, automated runtime SPDX license compliance gate (`npm run licenses`), Docker Dependabot updates, interactive Policy Gate editor (`.vulnlens-policy.json`), real CVSS v3.x calculator, live FIRST.org EPSS, bulk triage & CycloneDX VEX justification/waivers, 3-way multi-tab IndexedDB sync, gzipped bundle-size budgets (`npm run size`), Node test coverage gates (`npm run test:coverage`), and `@axe-core/playwright` WCAG 2.1 A/AA accessibility gates.
