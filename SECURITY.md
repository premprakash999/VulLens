# Security Policy

## Supported Versions

VulnLens follows a rolling release model on `main`. Security patches are applied to the latest release branch.

| Version | Supported |
| ------- | --------- |
| `2.x` (latest `main`) | Yes |
| `< 2.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Instead, please report them privately using one of these channels:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   Navigate to this repository's **Security** tab → **Advisories** → click **Report a vulnerability** to open a private security advisory directly with the maintainers.
2. **Direct Maintainer Contact:**
   If private vulnerability reporting is unavailable, open a minimal private disclosure request via the maintainer contact listed on the repository owner's GitHub profile (do not attach exploit payloads publicly).

### What to Include in Your Report
- Clear description of the vulnerability and potential impact
- Exact reproduction steps (e.g., crafted manifest, CSV, workspace JSON, or browser console trace)
- Affected browser version, mode (`Live` vs. `Air-Gapped`), and file/component path if known
- Suggested fix or mitigation, if you have one

### Response Timeline
- **Acknowledgement:** Within **48 hours**
- **Initial Triage & Severity Assessment:** Within **5 business days**
- **Remediation & Coordinated Disclosure:** Critical/High issues are prioritized for immediate patch release, with credit given to the reporter (unless anonymity is requested).

## Security Architecture & Scope

VulnLens is designed as a **100% browser-local, zero-backend** application. High-priority in-scope issues include:

- **Air-Gap / Egress Bypasses:** Any network call escaping `guardedFetch()`, `XMLHttpRequest`, or `sendBeacon` while `AIR_GAPPED` mode is active, or contacting hosts outside the `index.html` Content Security Policy (`connect-src`) allowlist.
- **Cross-Site Scripting (XSS) & Unsafe Link Rendering:** Any untrusted input (CVE titles/descriptions, ServiceNow CSVs, JFrog/Prisma exports, workspace JSON imports, or upstream API links) executing script or rendering unsafe URL schemes (`javascript:`, `data:`, `vbscript:`).
- **Parser Abuse / Denial of Service:** Crafted XML (`DOCTYPE`/`ENTITY`), JSON prototype pollution (`__proto__`), or CSV formula-injection (`=`, `+`, `-`, `@`) bypasses.
- **Supply-Chain Dependencies:** Confirmed exploitable vulnerabilities in bundled runtime dependencies.

### Out of Scope
- Upstream public API rate limits or transient outages from `api.github.com`, `services.nvd.nist.gov`, `api.osv.dev`, `api.deps.dev`, or `www.cisa.gov`
- Local self-XSS requiring the user to run code directly in their own browser DevTools
- Findings inside intentionally vulnerable example snippets under `src/rules/*.json` or `src/data/sample-sandbox.ts` (these are static educational fixtures)
