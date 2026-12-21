# PatchGuard v0.1.0 — Launch Kit (RU + EN)

> Дата сборки: 2026-12-22. Бюджет запуска: **0–1,200 ₽** (домен опционален; GitHub + npm + Cloudflare Pages = 0 ₽).  
> Приём платежей (проверено 2026-12): **Tribute** (10% комиссия, карты РФ + зарубежные → ₽ / USDT / TON), **Lava.top** (~8%), прямой **USDT (TRC20/TON)**. **Lemon Squeezy запрещён** (закрыл регистрацию `2026-11-16`, остановка `2027-03-31`).

---

## 1. 30-Minute Launch Checklist (RU)

1. **GitHub repo (5 мин):**
   - Создать публичный репозиторий `patchguard` под своим GitHub-аккаунтом.
   - Заменить `zaca-afk` в `README.md` и `site/index.html` на свой username.
   - Добавить поле `"repository"` в `package.json` (ссылку на GitHub-репо), чтобы `npmjs.com` корректно подтянул `assets/altushka-vpn-qr.jpg` в README.
   - `git init`, `git add .`, `git commit -m "feat: patchguard v0.1.0"`, `git push -u origin main`.
   - Добавить Topics: `supabase`, `rls`, `nextjs`, `mcp`, `claude-code`, `security`, `sarif`, `github-action`.
2. **npm publish (5 мин):**
   - Имя `patchguard` проверено как свободное на `registry.npmjs.org` (`HTTP 404`, 2026-12-22).
   - `npm login` → `npm publish --access public`.
   - Проверить запуск с нуля: `npx patchguard@0.1.0 --version`.
3. **Landing page на Cloudflare Pages (5 мин, 0 ₽):**
   - Задеплоить папку `site/` (`index.html`) через Cloudflare Pages (direct upload или Git).
   - Опционально (домен ~1,000–1,200 ₽ через карту Bybit): привязать `patchguard.dev` / `patchguard.sh`.
4. **Оплата через Tribute / USDT (10 мин):**
   - В Telegram `@tribute` создать:
     - Подписку **Pro PR-Guard** `$29/mo` (waitlist / pre-order с ручным онбордингом первых 10 команд).
     - Разовый продукт **Founding Pass** `$99/yr` (лимит 50 мест).
   - Вставить реальные ссылки вместо `#TODO-TRIBUTE-PRO` и `#TODO-USDT-FOUNDING` в `site/index.html`.
   - Рекомендуется сначала ставить **сбор email/Telegram + pre-order кнопку** (Distribution-First Gate: не пилить hosted-бэкенд до первых 3 оплат или 50+ активных установок).
5. **Первый трафик (5 мин):**
   - Опубликовать `Show HN`, посты на Reddit и тред в X из раздела 2 ниже.

---

## 2. Ready-to-Post Drafts (EN)

> **Anti-ban note:** Keep `@ALTUSHKA_VPN_BOT` inside GitHub `README.md`, `site/index.html`, and RU channels (Habr/VC.ru/Telegram). Do **not** paste VPN promos directly into Show HN or `r/supabase` / `r/nextjs` post bodies to avoid moderator removal.

### A. Show HN

**Title:** `Show HN: PatchGuard – Zero-dep PR-guard for Supabase RLS, Next.js auth, and MCP configs`

**Body:**
```text
I built PatchGuard (MIT, Node 20+, zero runtime dependencies) to catch the specific bugs AI coding agents (Claude Code, Cursor) repeatedly introduce in Supabase + Next.js repos.

What it checks (21 rules):
- Cross-migration SQL RLS (tracks CREATE TABLE and ALTER TABLE ... ENABLE ROW LEVEL SECURITY across every .sql file so split migrations don't false-positive)
- Permissive USING (true) / WITH CHECK (true), user_metadata in RLS, SECURITY DEFINER without search_path, GRANT ALL to anon, public storage buckets, views missing security_invoker = true
- Offline Base64URL JWT decoder (flags ONLY role === "service_role"; ignores anon keys)
- NEXT_PUBLIC_/VITE_ service_role exposure, provider tokens, .env/.gitignore hygiene
- Next.js getSession() on server, unauthenticated mutating API routes/Server Actions, webhooks parsing JSON without signature checks, IDOR filters, wildcard CORS + credentials, open redirects, XSS/SQLi
- Committed MCP JSON configs: hardcoded env secrets, unpinned npx -y packages, --dangerously-skip-permissions / Bash(*)

Outputs: terminal, JSON, SARIF v2.1.0, Markdown PR comment, and an agent remediation prompt. It also ships a dry-run SQL/.gitignore fixer (`patchguard fix .`) and a native stdio MCP server (`patchguard mcp`).

Try it without installing:
npx github:zaca-afk/patchguard scan .

Repo: https://github.com/zaca-afk/patchguard
Zero network calls, zero telemetry. Feedback on false positives is welcome.
```

### B. Reddit (`r/supabase`, `r/nextjs`, `r/ClaudeAI`, `r/cursor`)

**Title:** `Zero-dependency CLI + MCP server that catches Supabase RLS gaps, service_role JWT leaks, and unauth Next.js routes before merge`

**Body:**
```text
After seeing the same AI-generated bugs over and over (getSession() in Server Components, split SQL migrations missing ENABLE ROW LEVEL SECURITY, unverified Stripe webhooks, unpinned npx MCP configs), I shipped PatchGuard (MIT, 0 npm deps, 100% offline).

Quick highlights:
- 21 deterministic rules (Supabase SQL, secrets/JWT role check, Next.js API/auth, MCP configs)
- Ignores public anon JWTs (decodes payload offline, flags only service_role)
- Cross-migration RLS tracking (no false positive when RLS is enabled in 002_rls.sql)
- `patchguard fix .` previews deterministic SQL migrations + .gitignore updates (`--write` emits them)
- Built-in stdio MCP server (`npx -y github:zaca-afk/patchguard#v0.1.0 mcp`) with 4 tools for Claude Code / Cursor

Run: `npx github:zaca-afk/patchguard scan .`
GitHub: https://github.com/zaca-afk/patchguard

Would love to know which Supabase or Next.js footgun you want added as Rule #22.
```

### C. X / Twitter 4-Tweet Thread

1. `Shipped PatchGuard v0.1.0 — a zero-dependency security PR-guard for Supabase + Next.js + Claude Code repos. 21 deterministic rules. 0 network calls. Built-in MCP server. MIT. Try it: npx github:zaca-afk/patchguard scan .`
2. `Why another scanner? Generic linters scream about public Supabase anon keys and fail on split SQL migrations. PatchGuard decodes JWT payloads offline (flags service_role only) and tracks ENABLE ROW LEVEL SECURITY across every migration.`
3. `It also audits what AI agents commit: getSession() in server routes, unverified webhooks, IDOR filters, user_metadata in RLS, hardcoded MCP env tokens, unpinned npx -y packages, and Bash(*) rules.`
4. `Outputs: Terminal, JSON, SARIF v2.1.0, PR comment, and an agent-fix prompt to paste straight into Claude Code/Cursor. Plus dry-run SQL fix generation. Repo: https://github.com/zaca-afk/patchguard`

---

## 3. Ready-to-Post Drafts (RU)

### Habr / VC.ru Outline

**Заголовок:** «21 дыра, которую ИИ-агенты тащат в Supabase и Next.js: написал zero-dep CLI + MCP-сканер `patchguard`»

- **Блок 1 (проблема, цифры):** Почему обычные линтеры шумят на публичные `anon`-ключи и ломаются на разделённых миграциях (`001_init.sql` + `002_rls.sql`).
- **Блок 2 (архитектура):** Pure ESM Node.js >=20, 0 зависимостей, офлайн Base64URL JWT-декодер, 5 форматов вывода (включая SARIF v2.1.0 и промпт для агента), встроенный stdio MCP (`2024-11-05`).
- **Блок 3 (демо):** Вывод `npm run scan:demo` на уязвимом фикстурном проекте (`0/100 BLOCK`, 21 правило) и `clean-app` (`100/100 READY`, 0 ложных срабатываний).
- **Блок 4 (ссылки):** GitHub + `npx github:zaca-afk/patchguard scan .` + опрос, какие правила добавить под ваш стек.
- **Спонсорский / авторский блок (нативно в конце поста):** «Стабильный доступ к Claude Code, Cursor, Supabase и GitHub API без тормозов — мой бот **[@ALTUSHKA_VPN_BOT](https://t.me/ALTUSHKA_VPN_BOT)** в Telegram (быстрая выдача ключа).»

---

## 4. Unit Economics Snapshot & Kill Criteria

Модель (`unit_econ_forecast.py`, Grade D assumption на базе ARPU `$29/mo`, Tribute fee `10%`, var COGS `5%`, net margin `85%`, проверено в этой сессии):
- **Bear (P25):** M3 `$320` → M12 `$1,220` MRR (42 платящих), 12M profit `$6,304`
- **Base (P50):** M3 `$1,056` → M12 `$5,787` MRR (200 платящих), 12M profit `$26,667` (LTV `$547.78`, payback `0.20` мес)
- **Bull (P90):** M3 `$2,498` → M12 `$14,427` MRR (498 платящих), 12M profit `$63,796`

### Numeric Kill / Pivot Gates

| Checkpoint | Stop / Pivot Threshold | Greenlight Threshold | Action |
| --- | --- | --- | --- |
| **Day 14** | `< 50` npm downloads/wk **AND** `< 25` GitHub stars **AND** `0` waitlist/pre-orders | `>= 150` npm downloads/wk OR `>= 1` paid Founding Pass | If red: rewrite Show HN/Reddit angle & test targeted `r/supabase` rule post; do **not** build hosted dashboard |
| **Day 30** | `< 10` active repos in CI/MCP **AND** `0` paid subscriptions | `>= 3` paid users (`>= $87` MRR) OR `>= 2` Founding Passes (`$198` one-time) | If red: pivot to paid one-shot security audit script / B2B agency setup pack or kill |
| **Day 60** | `< $290` MRR (`< 10` subs) OR monthly churn `> 7%` | `>= $500` MRR (`>= 17` subs) AND churn `< 4.5%` | If green: build hosted GitHub App webhook dashboard + Telegram drift alerts |
