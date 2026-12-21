# PatchGuard v0.2.0 — Launch Kit (RU + EN)

> Updated: 2026-12-22. Live assets:
> - Repo: https://github.com/zaca-afk/patchguard (`v0.2.0`)
> - Interactive Browser Playground: https://zaca-afk.github.io/patchguard/#playground
> - Tribute Checkout: https://web.tribute.tg/s/1h7K (Card) / https://t.me/tribute/app?startapp=s1h7K (Card + Crypto/TON)
> - Manifests ready in root: `glama.json`, `smithery.yaml`, `server.json`

---

## 1. Anti-Ban Rules (CRITICAL)

- **1 subreddit per 48 hours.** `r/Supabase` (`1yqi7ik`) went live on 2026-12-22 — do NOT post another Reddit thread for at least 24–48h.
- **Zero VPN promo in EN Show HN / Reddit post bodies.** Keep `@ALTUSHKA_VPN_BOT` inside GitHub `README.md`, `site/index.html`, and RU articles (Habr/VC.ru).

---

## 2. Ready-to-Post Drafts (EN — `v0.2.0` + Browser Playground)

### A. `r/ClaudeAI` (Day 2 — MCP + `CLAUDE.md` angle)

**Title:** `Zero-dependency stdio MCP server (5 tools) that stops Claude Code from shipping Supabase RLS holes, unauth Edge Functions, and leaky .mcp.json configs`

**Body:**
```text
I built PatchGuard v0.2.0 (MIT, 0 npm deps, 100% offline, zero telemetry) after seeing the same patterns in public AI-built repos (in Oct 2026 an audit of 200 public GitHub repos found 27% of Supabase apps had unauthenticated Edge Functions using service_role, and 47% of 100 live AI-built apps had open tables).

What the stdio MCP server exposes (5 tools):
- scan_repository (25 deterministic rules: SQL RLS, Edge Functions, offline JWT decode, Next.js auth/webhooks/IDOR, MCP configs)
- check_supabase_rls (cross-migration RLS, (select auth.uid()) initPlan perf, dynamic exec_sql RPCs)
- check_edge_functions (service_role usage without JWT/signature verification, reads supabase/config.toml verify_jwt = false)
- check_secrets_and_mcp (hardcoded env secrets, unpinned npx -y, Bash(*), plaintext http:// remote MCP URLs)
- generate_rls_fix_sql (dry-run deterministic remediation migration)

Try it without installing (in-browser playground, 0 bytes uploaded):
https://zaca-afk.github.io/patchguard/#playground

Run locally or in .mcp.json:
npx github:zaca-afk/patchguard scan .
npx -y github:zaca-afk/patchguard#v0.2.0 mcp

Legacy repo? `--write-baseline` snapshots accepted debt so CI only blocks NEW regressions.
Repo: https://github.com/zaca-afk/patchguard

What's the nastiest config or SQL bug Claude Code committed in your repo?
```

### B. `r/nextjs` (Day 4 — Next.js App Router / Server Actions angle)

**Title:** `I built an offline CLI + browser playground to catch Next.js + Supabase footguns (getSession on server, unauth Server Actions, IDOR, leaked service_role keys)`

**Body:**
```text
In a Sep 2026 audit of 100 deployed AI-built Next.js + Supabase apps, 58% had an unauthenticated API route or Server Action and 12% shipped a Supabase service_role key to the browser.

PatchGuard v0.2.0 (MIT, 0 deps, offline) catches 25 deterministic issues before merge — including:
- supabase.auth.getSession() in Server Components / API routes / middleware
- Mutating route handlers and "use server" DB writes missing auth guards
- Webhooks calling req.json() without signature verification
- IDOR .eq('user_id', body.userId) filters, wildcard CORS + credentials, open redirects
- Offline Base64URL JWT decoding (flags ONLY service_role, ignores public anon keys)
- Cross-migration Supabase RLS + Edge Functions + (select auth.uid()) initPlan checks
- --baseline and --since origin/main PR diff mode

Live browser playground (paste code, 0 bytes uploaded): https://zaca-afk.github.io/patchguard/#playground
Run: npx github:zaca-afk/patchguard scan .
Repo: https://github.com/zaca-afk/patchguard
```

### C. Show HN (Day 5–6 — after npm alias is live or with `github:` link)

**Title:** `Show HN: PatchGuard – Zero-dep PR-guard for Supabase RLS, Edge Functions, and MCP`

**Body:**
```text
PatchGuard v0.2.0 is a zero-dependency Node 20+ CLI, composite GitHub Action, and 5-tool stdio MCP server for Supabase + Next.js + Claude Code/Cursor repos (MIT, offline, zero telemetry).

Why build another scanner?
- Generic secret scanners flag intentional public Supabase anon JWTs; PatchGuard decodes JWT payloads offline and flags only role === "service_role".
- Single-file SQL linters false-positive on split migrations (001_init.sql + 002_rls.sql); PatchGuard resolves CREATE TABLE, ENABLE ROW LEVEL SECURITY, and REVOKE EXECUTE across all migrations.
- Checks Supabase Edge Functions (supabase/functions/**) cross-referenced against verify_jwt = false in supabase/config.toml.
- Checks committed .mcp.json / .claude/settings.json (env secrets, unpinned npx -y, Bash(*), plaintext http:// URLs).
- Supports --write-baseline / --baseline (SHA-256 fingerprints) and --since <git-ref> so teams gate only new PR regressions.

Interactive client-side browser playground: https://zaca-afk.github.io/patchguard/#playground
CLI: npx github:zaca-afk/patchguard scan .
Repo: https://github.com/zaca-afk/patchguard

Would appreciate feedback on false positives or missing Supabase/Next.js edge cases.
```

---

## 3. Ready-to-Post Draft (RU — Habr / VC.ru, Day 6–7)

**Заголовок:** «47% открытых таблиц и 27% голых Edge Functions: написал zero-dep PR-guard и браузерный сканер для Supabase + Next.js + Claude Code»

- **Блок 1 (факты 2025–2026):** `CVE-2025-48757` (10.3% из 1 645 Lovable-приложений), Escape (60% из 5 600), vibecheck (Sep 2026, N=100: 47% открытых таблиц, 58% unauth роутов, 12% `service_role` в клиенте), T. Ferdous (Oct 2026, N=200: 27% Edge Functions с `service_role` без проверки JWT).
- **Блок 2 (архитектура v0.2.0):** 25 правил, 0 зависимостей, офлайн JWT-декодер, `--baseline`, `--since origin/main`, 5 инструментов MCP (`glama.json` / `smithery.yaml` / `server.json`), SARIF v2.1.0, dry-run SQL фиксер с `(select auth.uid())`.
- **Блок 3 (попробовать без установки):** ссылка на интерактивный playground https://zaca-afk.github.io/patchguard/#playground и `npx github:zaca-afk/patchguard scan .`.
- **Спонсорский / авторский блок (нативно в конце):** «Стабильный доступ к Claude Code, Cursor, Supabase и GitHub API без тормозов — мой бот **[@ALTUSHKA_VPN_BOT](https://t.me/ALTUSHKA_VPN_BOT)** в Telegram.»

---

## 4. MCP & Action Directory Submission Checklist

1. **Glama (`https://glama.ai/mcp/servers`):** Submit `https://github.com/zaca-afk/patchguard` (root `glama.json` already claims ownership for `zaca-afk`).
2. **Smithery (`https://smithery.ai/new`):** Connect `zaca-afk/patchguard` (root `smithery.yaml` already configured for `v0.2.0`).
3. **`punkpeye/awesome-mcp-servers`:** Open PR adding under **Security** section:
   `- [zaca-afk/patchguard](https://github.com/zaca-afk/patchguard) 📇 🏠 - Zero-dependency offline security PR-guard & 5-tool MCP server for Supabase RLS, Edge Functions, Next.js auth/webhooks, secrets, and MCP configs (25 rules, SARIF, baseline CI gate).`
4. **GitHub Marketplace Action:** Open Release `v0.2.0` → Edit → check *"Publish this Action to the GitHub Marketplace"* (free).
