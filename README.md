# PatchGuard

**[English](README.md)** · [Русский](README.ru.md)

[![CI](https://github.com/zaca-afk/patchguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zaca-afk/patchguard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/patchguard?color=34d399)](https://www.npmjs.com/package/patchguard)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-PatchGuard%20Action-a78bfa?logo=github)](https://github.com/marketplace/actions/patchguard-security-pr-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa.svg)](LICENSE)
[![Rules](https://img.shields.io/badge/rules-25-34d399.svg)](#all-25-rules)
[![Dependencies](https://img.shields.io/badge/dependencies-0-34d399.svg)](package.json)
[![Playground](https://img.shields.io/badge/playground-live-a78bfa.svg)](https://zaca-afk.github.io/patchguard/#playground)
[![skills.sh](https://img.shields.io/badge/skills.sh-patchguard--security-18181b.svg)](https://skills.sh/zaca-afk/patchguard)
[![PatchGuard MCP server](https://glama.ai/mcp/servers/zaca-afk/patchguard/badges/score.svg)](https://glama.ai/mcp/servers/zaca-afk/patchguard)

Zero-dependency security PR-guard for **Supabase + Edge Functions + Next.js + Claude Code / MCP** repositories.

**[Interactive Browser Playground & Docs](https://zaca-afk.github.io/patchguard/)** · **[npm Package](https://www.npmjs.com/package/patchguard)** · **[Glama MCP](https://glama.ai/mcp/servers/zaca-afk/patchguard)** · **[GitHub Marketplace Action](https://github.com/marketplace/actions/patchguard-security-pr-guard)** · **[GitHub Repository](https://github.com/zaca-afk/patchguard)**

> **Sponsor:** Need fast, low-latency access to Claude Code, Supabase, GitHub & AI APIs? Try **[@ALTUSHKA_VPN_BOT](https://t.me/ALTUSHKA_VPN_BOT)** in Telegram.

- **25 deterministic rules** across cross-migration SQL RLS (`initPlan` `(select auth.uid())`, dynamic SQL `exec_sql`), Supabase Edge Functions (`verify_jwt = false` + `service_role`), offline JWT `service_role` decoding, Next.js auth/webhook/IDOR checks, and committed MCP/agent JSON configs (including plaintext `http://` endpoints).
- **Zero runtime dependencies** (pure ESM, Node.js `>= 20`), offline execution, zero telemetry.
- **Legacy-debt CI lock-in:** `--write-baseline` / `--baseline` suppresses accepted legacy debt by SHA-256 fingerprint while blocking *new* regressions; `--since <git-ref>` and `--changed-only` keep full SQL context while scoping reports to PR diffs.
- **5 output formats:** `terminal`, `json`, `sarif` (v2.1.0), `pr-comment`, `agent-prompt`.
- **Deterministic auto-fixer:** dry-run by default; `--write` generates a timestamped Supabase SQL migration (using `(select auth.uid())`) and updates `.gitignore`.
- **Native stdio MCP server** (`patchguard mcp`) with **5 tools** for Claude Code, Cursor, and Antigravity.

## Quickstart

```bash
# Scan current repository via npm (GitHub fallback: npx github:zaca-afk/patchguard scan .)
npx patchguard scan .

# Snapshot legacy debt once, then fail CI only on NEW findings
npx patchguard scan . --write-baseline
npx patchguard scan . --baseline .patchguard-baseline.json --fail-on high

# Scan only files changed on your PR branch (preserves cross-migration SQL context)
npx patchguard scan . --since origin/main --format pr-comment

# Generate SARIF v2.1.0 or agent remediation prompt
npx patchguard scan . --format sarif --out patchguard.sarif
npx patchguard scan . --format agent-prompt

# Preview or emit deterministic SQL / .gitignore fixes
npx patchguard fix .
npx patchguard fix . --write
```

After cloning this repo, run `npm run scan:demo` to see all **25** rules fire on the included vulnerable fixture.

## Score & Verdicts

`score = clamp(0, 100, 100 - 25 * critical - 10 * high - 3 * medium)`

- `BLOCK`: any `CRITICAL` finding (default `--fail-on critical` exits `1`)
- `FIX_FIRST`: zero `CRITICAL`, at least one `HIGH` or `score < 80`
- `READY`: zero `CRITICAL`/`HIGH` and `score >= 80`

## All 25 Rules

| ID | Category | Severity | CWE | Check |
| --- | --- | --- | --- | --- |
| `PG-SQL-001` | Supabase SQL | CRITICAL | CWE-862 | `CREATE TABLE` in `public`/unqualified schema without `ENABLE ROW LEVEL SECURITY` in any migration |
| `PG-SQL-002` | Supabase SQL | CRITICAL | CWE-284 | Permissive `USING (true)` / `WITH CHECK (true)` policy without `auth.uid()` |
| `PG-SQL-003` | Supabase SQL | CRITICAL | CWE-269 | Client-editable `user_metadata` / `raw_user_meta_data` in RLS policy or `auth.jwt()` |
| `PG-SQL-004` | Supabase SQL | HIGH | CWE-426 | `SECURITY DEFINER` function without `SET search_path` |
| `PG-SQL-005` | Supabase SQL | HIGH | CWE-732 | `GRANT ALL` or `INSERT/UPDATE/DELETE` to `anon`/`public` |
| `PG-SQL-006` | Supabase SQL | HIGH | CWE-732 | Public `storage.buckets` insert or open `storage.objects` write policy without `auth.uid()` |
| `PG-SQL-007` | Supabase SQL | MEDIUM | CWE-863 | `CREATE VIEW` without `security_invoker = true` |
| `PG-SQL-008` | Supabase SQL | MEDIUM | CWE-400 | Unwrapped `auth.uid()` / `auth.jwt()` in RLS policy (use `(select auth.uid())` initPlan) |
| `PG-SQL-009` | Supabase SQL | CRITICAL | CWE-89 | Dynamic SQL function (`EXECUTE` / `exec_sql`) without `REVOKE EXECUTE FROM PUBLIC, anon` |
| `PG-EDGE-001` | Edge Functions | CRITICAL | CWE-306 | `supabase/functions/**` using `service_role` / `sb_secret_` without caller JWT or webhook signature check (`config.toml` aware) |
| `PG-SEC-001` | Secrets | CRITICAL | CWE-798 | Offline Base64URL JWT decode matching `role === "service_role"` (`anon` keys ignored) |
| `PG-SEC-002` | Secrets | CRITICAL | CWE-200 | `SUPABASE_SERVICE_ROLE_KEY` or `sb_secret_` in `NEXT_PUBLIC_`/`VITE_` or `"use client"` |
| `PG-SEC-003` | Secrets | CRITICAL | CWE-798 | Provider secret literals (Anthropic, OpenAI, Stripe, GitHub, AWS, Google, Telegram) |
| `PG-SEC-004` | Secrets | HIGH | CWE-312 | Committed real `.env` secrets or missing `.env` entries in `.gitignore` |
| `PG-SEC-005` | Secrets | HIGH | CWE-200 | Privileged `createClient` in `components/`/`hooks/` or returning `process.env` secrets in JSON |
| `PG-NEXT-001` | Next.js | CRITICAL | CWE-287 | `supabase.auth.getSession()` in Server Components, API routes, Server Actions, or middleware |
| `PG-NEXT-002` | Next.js | CRITICAL | CWE-306 | Mutating API route or Server Action DB write missing auth guard |
| `PG-NEXT-003` | Next.js | CRITICAL | CWE-345 | Webhook handler parsing JSON without signature verification |
| `PG-NEXT-004` | Next.js | HIGH | CWE-639 | IDOR ownership filter using untrusted request body/params/formData ID |
| `PG-NEXT-005` | Next.js | HIGH | CWE-942 | Wildcard CORS + `Allow-Credentials: true` or open redirect from `searchParams` |
| `PG-NEXT-006` | Next.js | HIGH | CWE-79 | Unsafe raw HTML prop, dynamic code evaluation, unsafe raw SQL, or SQL template interpolation |
| `PG-MCP-001` | MCP Config | CRITICAL | CWE-798 | Hardcoded API keys/tokens in committed MCP/agent JSON `env` blocks |
| `PG-MCP-002` | MCP Config | MEDIUM | CWE-829 | Unpinned `npx -y <pkg>` without `@version` in MCP args |
| `PG-MCP-003` | MCP Config | HIGH | CWE-250 | `--dangerously-skip-permissions` or wildcard `Bash(*)` allow rule in shared agent config |
| `PG-MCP-004` | MCP Config | HIGH | CWE-319 | Unencrypted non-loopback `http://` remote MCP URL or hardcoded auth header |

## MCP Server Setup (Claude Code / Cursor / Antigravity)

Add to `.mcp.json` (Official MCP Registry ID: `io.github.zaca-afk/patchguard`; also ships `glama.json`, `server.json`, and an agent skill installable via `npx skills add zaca-afk/patchguard`):

```json
{
  "mcpServers": {
    "patchguard": {
      "command": "npx",
      "args": ["-y", "patchguard@0.2.4", "mcp"]
    }
  }
}
```

Tools exposed over JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`):
- `scan_repository` — full 25-rule scan (optional `categories` filter)
- `check_supabase_rls` — SQL migrations & initPlan/dynamic SQL checks
- `check_edge_functions` — Supabase Edge Functions + `config.toml` audit
- `check_secrets_and_mcp` — secrets, JWTs, `.env`, and MCP JSON configs
- `generate_rls_fix_sql` — dry-run deterministic SQL remediation migration

### Try it on Glama

Browse PatchGuard's 5 MCP tools, check its quality score, or test it online with [MCP Inspector](https://glama.ai/mcp/inspector) on the [Glama MCP server listing](https://glama.ai/mcp/servers/zaca-afk/patchguard).

[![PatchGuard MCP server](https://glama.ai/mcp/servers/zaca-afk/patchguard/badges/card.svg)](https://glama.ai/mcp/servers/zaca-afk/patchguard)

## GitHub Action

Published on **[GitHub Marketplace](https://github.com/marketplace/actions/patchguard-security-pr-guard)**. Runs in a single pass with zero shell interpolation (`env:` -> `bin/action-entrypoint.mjs`) and automatically appends a Markdown summary to `GITHUB_STEP_SUMMARY` (`write-summary: 'true'`). Supports `since` for PR-diff scoping alongside `baseline` and `sarif-file`.

```yaml
name: PatchGuard
on: [pull_request]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
      - uses: zaca-afk/patchguard@v0
        with:
          path: '.'
          format: 'pr-comment'
          fail-on: 'high'
          since: 'origin/main'
          baseline: '.patchguard-baseline.json'
          sarif-file: 'patchguard.sarif'
          write-summary: 'true'
```

## Free vs Pro

| Feature | Open Source (MIT) | Pro PR-Guard ($29/mo) | Founding Pass ($99/yr) |
| --- | --- | --- | --- |
| 25-rule CLI, Action, SARIF, 5 MCP tools | Included | Included | Included |
| `--baseline`, `--since`, SQL/`.gitignore` fixer | Included | Included | Included |
| Concierge PR-bot & SARIF onboarding | — | Included (10 repos) | Included (annual) |
| Telegram/Slack leak drift alerts | — | Included | Included |
| Priority custom rule requests | — | — | Included |

**Upgrade:** [PatchGuard Pro ($29/mo) & Founding Pass ($99/yr) — Card via web](https://web.tribute.tg/s/1h7K) · [Card & Crypto via Telegram](https://t.me/tribute/app?startapp=s1h7K)

## Sponsor

<table>
  <tr>
    <td width="164" align="center">
      <a href="https://t.me/ALTUSHKA_VPN_BOT">
        <img src="assets/altushka-vpn-qr.jpg" width="148" alt="@ALTUSHKA_VPN_BOT QR code" />
      </a>
    </td>
    <td>
      <strong>ALTUSHKA VPN — <a href="https://t.me/ALTUSHKA_VPN_BOT">@ALTUSHKA_VPN_BOT</a></strong><br /><br />
      Stable, low-latency VPN for AI coding tools, Claude Code, Cursor, Supabase, GitHub, and npm.<br />
      Instant setup directly inside Telegram — open <a href="https://t.me/ALTUSHKA_VPN_BOT">t.me/ALTUSHKA_VPN_BOT</a> or scan the QR code.
    </td>
  </tr>
</table>

## License

MIT — see [LICENSE](LICENSE).
