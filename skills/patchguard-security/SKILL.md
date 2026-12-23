---
name: patchguard-security
description: Run deterministic offline security checks on Supabase SQL migrations (RLS, initPlan, dynamic SQL), Edge Functions, Next.js App/Pages Router auth/webhooks/IDOR, secrets (offline JWT service_role decode), and MCP JSON configs using PatchGuard v0.2.2.
---

# PatchGuard Security Skill

Use PatchGuard (`v0.2.2`, MIT, zero runtime dependencies, 100% offline) to audit and remediate Supabase + Next.js + MCP repositories before committing or merging a PR.

## Quick Commands
- Full scan (25 deterministic rules):
  `npx --yes github:zaca-afk/patchguard scan .`
- Agent remediation prompt output:
  `npx --yes github:zaca-afk/patchguard scan . --format agent-prompt`
- Preview deterministic SQL and `.gitignore` fixes (dry-run):
  `npx --yes github:zaca-afk/patchguard fix .`
- Emit SQL migration (uses scalar `(select auth.uid())` subqueries) and update `.gitignore`:
  `npx --yes github:zaca-afk/patchguard fix . --write`
- Legacy repo adoption (fail only on NEW regressions):
  `npx --yes github:zaca-afk/patchguard scan . --write-baseline`
  `npx --yes github:zaca-afk/patchguard scan . --baseline .patchguard-baseline.json --fail-on high`
- Scan PR diff only while keeping cross-migration SQL context:
  `npx --yes github:zaca-afk/patchguard scan . --since origin/main --format pr-comment`

## MCP Server Config (`.mcp.json`)
```json
{
  "mcpServers": {
    "patchguard": {
      "command": "npx",
      "args": ["-y", "github:zaca-afk/patchguard#v0.2.2", "mcp"]
    }
  }
}
```

Tools: `scan_repository`, `check_supabase_rls`, `check_edge_functions`, `check_secrets_and_mcp`, `generate_rls_fix_sql`.

## Docs & Playground
- Interactive browser playground: https://zaca-afk.github.io/patchguard/#playground
- GitHub Marketplace Action: https://github.com/marketplace/actions/patchguard-security-pr-guard
- Repository: https://github.com/zaca-afk/patchguard
