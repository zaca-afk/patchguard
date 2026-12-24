# Changelog

All notable changes to PatchGuard are documented in this file.

## [0.2.4] - 2026-12-25

### Added & Changed
- Added `"mcpName": "io.github.zaca-afk/patchguard"` to `package.json` and upgraded `server.json` to schema `2025-12-11` (`description` <= 100 chars, `registryBaseUrl`, `runtimeHint`) for Official MCP Registry publishing (`registry.modelcontextprotocol.io`).
- Synced `src/version.js`, `smithery.yaml`, `README.md`, `site/index.html`, `site/llms.txt`, `site/og-card.png`, and `test/scanner.test.js` to `v0.2.4`.

### Security (`skills.sh` Snyk Audit Hardening)
- Removed `--yes` / `-y` auto-install flags and removed the `github:` runtime execution fallback URL from `skills/patchguard-security/SKILL.md` to resolve Snyk `E004` / `E005` triggers.
- Explicitly documented that `--write` and `--write-baseline` file-writing flags must only be run when explicitly requested by the user.

## [0.2.3] - 2026-12-24

### Added & Changed
- Published official `patchguard` package to the npm registry (`https://www.npmjs.com/package/patchguard`) and switched primary CLI/MCP docs, `server.json`, `smithery.yaml`, `formatAgentPrompt`, and landing page snippets to `npx patchguard` / `patchguard@0.2.3` (GitHub source remains an optional fallback).
- Normalized `package.json` `bin` entry from `"./bin/patchguard.js"` to `"bin/patchguard.js"` so `npm publish` emits zero auto-correction warnings.
- Updated `site/index.html` and `README.md` with npm version badge and links, and refreshed `site/og-card.png`.

### Security (skills.sh Snyk Audit Hardening)
- Resolved **`W007` (HIGH)**: added explicit Credential & Secret Handling redaction guardrails in `skills/patchguard-security/SKILL.md` forbidding printing/quoting raw secrets, `.env` values, API keys, or raw JWT strings into model context, PR comments, or commits.
- Resolved **`W012` (MEDIUM)**: switched skill commands from `github:` URLs to pinned npm package version `npx --yes patchguard@0.2.3`.
- Resolved **`W013` (MEDIUM)**: marked MCP config as optional and user-initiated only, explicitly forbidding automatic creation or modification of `.mcp.json` or agent configs without explicit user request.

## [0.2.2] - 2026-12-24

### Fixed
- Fixed MCP `generate_rls_fix_sql` tool (`src/mcpServer.js`) so it reports unresolved manual SQL findings (such as `PG-SQL-003`, `PG-SQL-005`, `PG-SQL-006`, `PG-SQL-008`, `PG-SQL-009`) as commented manual-remediation guidance instead of falsely returning `all SQL checks passed` when no automated DDL migration is generated. Also appends manual SQL findings below generated DDL migrations when both are present.
- Added regression test verifying `generate_rls_fix_sql` surfaces `PG-SQL-003` manual remediation guidance.

### Polish & Distribution
- Published composite Action to GitHub Marketplace (`PatchGuard Security PR-Guard`).
- Achieved Lighthouse `100 / 100 / 100 / 100` (Accessibility, Best Practices, SEO, Agentic Browsing) on both mobile and desktop (`site/index.html` WCAG AA contrast and ARIA tablist/tabpanel fixes).
- Synced `server.json`, `smithery.yaml`, `skills/patchguard-security/SKILL.md`, `README.md`, `site/index.html`, `site/llms.txt`, `site/sitemap.xml`, and `site/og-card.png` to `v0.2.2`.

## [0.2.1] - 2026-12-22

### Security & Reliability
- Hardened composite GitHub Action by moving execution from inline bash interpolation to `bin/action-entrypoint.mjs` (reads all inputs via `env:`, zero shell interpolation, single-pass scan, cross-platform Node.js).
- Added `since` and `write-summary` Action inputs; writes formatted Markdown summaries to `GITHUB_STEP_SUMMARY` by default.
- Replaced `LICENSE` with verbatim SPDX MIT License text for proper GitHub license detection.
- Centralized `VERSION` in `src/version.js` across CLI, scanner output, and MCP server metadata.
- Added `action-e2e` job in CI testing `uses: ./` against both `clean-app` and `vulnerable-app` fixtures, including SARIF and outputs verification.
- Upgraded GitHub Actions workflows and Action runner setup to native Node 24 majors (`actions/checkout@v7`, `actions/setup-node@v7`, `actions/configure-pages@v6`, `actions/upload-pages-artifact@v5`, `actions/deploy-pages@v5`).

### Documentation & OSS Metadata
- Added `SECURITY.md`, `CHANGELOG.md`, `.github/FUNDING.yml`, and issue templates for false positives/bugs and rule requests.
- Synced `server.json`, `smithery.yaml`, `skills/patchguard-security/SKILL.md`, `README.md`, `site/index.html`, `site/llms.txt`, `site/sitemap.xml`, and `site/og-card.png` to `v0.2.1`.
- Included `skills/`, `SECURITY.md`, and `CHANGELOG.md` in package `files`.

## [0.2.0] - 2026-12-22

- Expanded ruleset to 25 deterministic rules (`PG-SQL-008` initPlan, `PG-SQL-009` dynamic SQL, `PG-EDGE-001` Supabase Edge Functions + `config.toml`, `PG-MCP-004` remote MCP HTTP/auth headers).
- Added `--write-baseline` / `--baseline` SHA-256 fingerprint suppression and `--since` / `--changed-only` PR diff mode.
- Added `check_edge_functions` as the 5th stdio MCP tool.
- Shipped client-side browser playground (`site/index.html`), SEO/AEO discovery files (`llms.txt`, `robots.txt`, `sitemap.xml`, `og-card.png`), MCP directory manifests (`glama.json`, `smithery.yaml`, `server.json`), and `skills/patchguard-security/SKILL.md`.

## [0.1.0] - 2026-12-21

- Initial release with 21 deterministic rules, offline JWT `service_role` decode, cross-migration SQL RLS tracking, dry-run SQL/`.gitignore` fixer, 5 output formats (including SARIF v2.1.0), composite GitHub Action, and 4-tool stdio MCP server.
