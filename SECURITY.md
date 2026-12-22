# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | Security fixes backported to `0.2.x` only |

## Threat Model & Privacy

PatchGuard is a deterministic, zero-dependency CLI, composite GitHub Action, and local stdio MCP server.

- Runs 100% locally / inside your own GitHub Actions runner.
- Zero runtime dependencies (`dependencies: {}`).
- Zero network calls and zero telemetry.
- JWT payload inspection (`PG-SEC-001`) uses offline Base64URL decoding only.
- GitHub Action inputs are passed through environment variables to `bin/action-entrypoint.mjs` rather than interpolated into shell scripts.
- `patchguard fix` defaults to dry-run mode and only writes a new SQL migration and `.gitignore` entries when `--write` is explicitly passed.

## Reporting a Vulnerability

Please report security issues (for example: bypasses in rule detection, path traversal, shell injection, or unexpected file writes) privately via **GitHub Private Vulnerability Reporting**:

1. Open the repository **Security** tab on GitHub and click **Report a vulnerability** (GitHub Security Advisories).
2. If private advisories are unavailable, open a minimal issue at https://github.com/zaca-afk/patchguard/issues without including live credentials or exploit payloads against third-party systems.

Include:
- PatchGuard version (`patchguard --version`)
- Minimal anonymized reproduction fixture
- Expected vs. actual finding or exit code
