---
name: patchguard-security
description: Run deterministic offline security checks on Supabase SQL migrations (RLS, initPlan, dynamic SQL), Edge Functions, Next.js App/Pages Router auth/webhooks/IDOR, secrets (redacted offline JWT service_role check), and MCP JSON configs using PatchGuard v0.2.4.
---

# PatchGuard Security Skill

Use PatchGuard (`v0.2.4`, MIT, zero runtime dependencies, 100% offline) to audit and remediate Supabase + Next.js + MCP repositories before committing or merging a PR. Install or approve the pinned npm package `patchguard@0.2.4` explicitly before running commands.

## Quick Commands
- Full scan (25 deterministic rules, read-only):
  `npx patchguard@0.2.4 scan .`
- Agent remediation prompt output (emits redacted finding locations and guidance only, read-only):
  `npx patchguard@0.2.4 scan . --format agent-prompt`
- Preview deterministic SQL and `.gitignore` fixes (dry-run, read-only):
  `npx patchguard@0.2.4 fix .`
- Emit SQL migration (uses scalar `(select auth.uid())` subqueries) and update `.gitignore` (only run `--write` when explicitly requested by the user):
  `npx patchguard@0.2.4 fix . --write`
- Legacy repo adoption (only run `--write-baseline` when explicitly requested by the user):
  `npx patchguard@0.2.4 scan . --write-baseline`
  `npx patchguard@0.2.4 scan . --baseline .patchguard-baseline.json --fail-on high`
- Scan PR diff only while keeping cross-migration SQL context (read-only):
  `npx patchguard@0.2.4 scan . --since origin/main --format pr-comment`

## Credential & Secret Handling
- Never print, echo, quote, or copy raw secrets, `.env` values, API keys, tokens, or raw JWT strings into model context, PR comments, commit messages, or external tools.
- Report secret findings (`PG-SEC-*`) strictly by file path, line number, rule ID, CWE, and a redacted summary.
- JWT payload decoding runs strictly offline and in memory solely to inspect the `role` claim (`service_role` vs `anon`); never transmit tokens over the network.
- `--format agent-prompt` outputs redacted findings and remediation instructions only — never paste secret-bearing file contents back into prompts.

## Optional MCP Server Config (User-Initiated Only)
**Do NOT create or modify `.mcp.json` or any editor/agent configuration files automatically.** Only provide this snippet or update an MCP config when explicitly requested by the user:

```json
{
  "mcpServers": {
    "patchguard": {
      "command": "npx",
      "args": ["patchguard@0.2.4", "mcp"]
    }
  }
}
```

Tools: `scan_repository`, `check_supabase_rls`, `check_edge_functions`, `check_secrets_and_mcp`, `generate_rls_fix_sql`.

## Docs & Playground
- npm package: https://www.npmjs.com/package/patchguard
- Interactive browser playground: https://zaca-afk.github.io/patchguard/#playground
- GitHub Marketplace Action: https://github.com/marketplace/actions/patchguard-security-pr-guard
- Repository: https://github.com/zaca-afk/patchguard
