# PatchGuard

[English](README.md) · **[Русский](README.ru.md)**

[![CI](https://github.com/zaca-afk/patchguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zaca-afk/patchguard/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/patchguard?color=34d399)](https://www.npmjs.com/package/patchguard)
[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-PatchGuard%20Action-a78bfa?logo=github)](https://github.com/marketplace/actions/patchguard-security-pr-guard)
[![License: MIT](https://img.shields.io/badge/License-MIT-a78bfa.svg)](LICENSE)
[![Rules](https://img.shields.io/badge/rules-25-34d399.svg)](#все-25-правил)
[![Dependencies](https://img.shields.io/badge/dependencies-0-34d399.svg)](package.json)
[![Playground](https://img.shields.io/badge/playground-live-a78bfa.svg)](https://zaca-afk.github.io/patchguard/?lang=ru#playground)
[![skills.sh](https://img.shields.io/badge/skills.sh-patchguard--security-18181b.svg)](https://skills.sh/zaca-afk/patchguard)
[![PatchGuard MCP server](https://glama.ai/mcp/servers/zaca-afk/patchguard/badges/score.svg)](https://glama.ai/mcp/servers/zaca-afk/patchguard)

Локальный zero-dependency PR-guard безопасности для репозиториев на **Supabase + Edge Functions + Next.js + Claude Code / MCP**.

**[Интерактивная песочница и документация (RU)](https://zaca-afk.github.io/patchguard/?lang=ru)** · **[npm-пакет](https://www.npmjs.com/package/patchguard)** · **[Glama MCP](https://glama.ai/mcp/servers/zaca-afk/patchguard)** · **[GitHub Marketplace Action](https://github.com/marketplace/actions/patchguard-security-pr-guard)** · **[Репозиторий](https://github.com/zaca-afk/patchguard)**

> **Спонсор:** нужен быстрый и стабильный доступ к Claude Code, Cursor, Supabase, GitHub и AI API? Попробуй **[@ALTUSHKA_VPN_BOT](https://t.me/ALTUSHKA_VPN_BOT)** в Telegram.

- **25 детерминированных правил**: кросс-миграционный анализ SQL RLS (`initPlan` `(select auth.uid())`, динамический SQL `exec_sql`), Supabase Edge Functions (`verify_jwt = false` + `service_role`), офлайн-декодирование JWT с проверкой `service_role`, проверки авторизации/вебхуков/IDOR в Next.js и аудит закоммиченных конфигов MCP/агентов (включая открытые `http://` эндпоинты).
- **Ноль runtime-зависимостей** (чистый ESM, Node.js `>= 20`), полная работа офлайн, ноль телеметрии.
- **Фиксация легаси-долга в CI:** `--write-baseline` / `--baseline` подавляет уже принятые старые находки по SHA-256 отпечатку и блокирует только *новые* регрессии; `--since <git-ref>` и `--changed-only` сохраняют полный контекст SQL-миграций, но фильтруют отчёт по диффу PR.
- **5 форматов вывода:** `terminal`, `json`, `sarif` (v2.1.0), `pr-comment`, `agent-prompt`.
- **Детерминированный автофиксер:** по умолчанию работает в режиме dry-run; `--write` создаёт SQL-миграцию Supabase с отметкой времени (используя `(select auth.uid())`) и дополняет `.gitignore`.
- **Нативный stdio MCP-сервер** (`patchguard mcp`) с **5 инструментами** для Claude Code, Cursor и Antigravity.

## Быстрый старт

```bash
# Проверить текущий репозиторий через npm (резервный запуск с GitHub: npx github:zaca-afk/patchguard scan .)
npx patchguard scan .

# Один раз зафиксировать старый долг, затем ронять CI только на НОВЫХ находках
npx patchguard scan . --write-baseline
npx patchguard scan . --baseline .patchguard-baseline.json --fail-on high

# Проверить только файлы, изменённые в ветке PR (с сохранением кросс-миграционного SQL-контекста)
npx patchguard scan . --since origin/main --format pr-comment

# Сгенерировать SARIF v2.1.0 или промпт исправлений для ИИ-агента
npx patchguard scan . --format sarif --out patchguard.sarif
npx patchguard scan . --format agent-prompt

# Предпросмотр или генерация детерминированных фиксов SQL / .gitignore
npx patchguard fix .
npx patchguard fix . --write
```

После клонирования репозитория запусти `npm run scan:demo`, чтобы увидеть срабатывание всех **25** правил на встроенной уязвимой фикстуре.

## Оценка и вердикты

`score = clamp(0, 100, 100 - 25 * critical - 10 * high - 3 * medium)`

- `BLOCK`: есть хотя бы одна `CRITICAL`-находка (по умолчанию `--fail-on critical` завершает процесс с кодом `1`)
- `FIX_FIRST`: `CRITICAL` нет, но есть минимум одна `HIGH` или `score < 80`
- `READY`: `CRITICAL`/`HIGH` отсутствуют и `score >= 80`

## Все 25 правил

| ID | Категория | Критичность | CWE | Что проверяется |
| --- | --- | --- | --- | --- |
| `PG-SQL-001` | Supabase SQL | CRITICAL | CWE-862 | `CREATE TABLE` в схеме `public`/без схемы без `ENABLE ROW LEVEL SECURITY` ни в одной миграции |
| `PG-SQL-002` | Supabase SQL | CRITICAL | CWE-284 | Слишком широкая политика `USING (true)` / `WITH CHECK (true)` без `auth.uid()` |
| `PG-SQL-003` | Supabase SQL | CRITICAL | CWE-269 | Изменяемые клиентом `user_metadata` / `raw_user_meta_data` в политике RLS или `auth.jwt()` |
| `PG-SQL-004` | Supabase SQL | HIGH | CWE-426 | Функция `SECURITY DEFINER` без `SET search_path` |
| `PG-SQL-005` | Supabase SQL | HIGH | CWE-732 | `GRANT ALL` или `INSERT/UPDATE/DELETE` для `anon`/`public` |
| `PG-SQL-006` | Supabase SQL | HIGH | CWE-732 | Публичная вставка в `storage.buckets` или открытая запись в `storage.objects` без `auth.uid()` |
| `PG-SQL-007` | Supabase SQL | MEDIUM | CWE-863 | `CREATE VIEW` без `security_invoker = true` |
| `PG-SQL-008` | Supabase SQL | MEDIUM | CWE-400 | Необёрнутый `auth.uid()` / `auth.jwt()` в политике RLS (используй `(select auth.uid())` для initPlan) |
| `PG-SQL-009` | Supabase SQL | CRITICAL | CWE-89 | Динамический SQL (`EXECUTE` / `exec_sql`) без `REVOKE EXECUTE FROM PUBLIC, anon` |
| `PG-EDGE-001` | Edge Functions | CRITICAL | CWE-306 | `supabase/functions/**` с `service_role` / `sb_secret_` без проверки JWT или подписи вебхука (с учётом `config.toml`) |
| `PG-SEC-001` | Secrets | CRITICAL | CWE-798 | Офлайн-декодирование JWT Base64URL с проверкой `role === "service_role"` (публичные `anon`-ключи игнорируются) |
| `PG-SEC-002` | Secrets | CRITICAL | CWE-200 | `SUPABASE_SERVICE_ROLE_KEY` или `sb_secret_` в `NEXT_PUBLIC_`/`VITE_` или `"use client"` |
| `PG-SEC-003` | Secrets | CRITICAL | CWE-798 | Литералы ключей провайдеров (Anthropic, OpenAI, Stripe, GitHub, AWS, Google, Telegram) |
| `PG-SEC-004` | Secrets | HIGH | CWE-312 | Закоммиченный `.env` с реальными значениями или отсутствие `.env` в `.gitignore` |
| `PG-SEC-005` | Secrets | HIGH | CWE-200 | Привилегированный `createClient` в `components/`/`hooks/` или возврат секретов `process.env` в JSON |
| `PG-NEXT-001` | Next.js | CRITICAL | CWE-287 | `supabase.auth.getSession()` в Server Components, API-роутах, Server Actions или middleware |
| `PG-NEXT-002` | Next.js | CRITICAL | CWE-306 | Изменяющий API-роут или запись в БД из Server Action без проверки авторизации |
| `PG-NEXT-003` | Next.js | CRITICAL | CWE-345 | Обработчик вебхука, парсящий JSON без проверки подписи |
| `PG-NEXT-004` | Next.js | HIGH | CWE-639 | IDOR-фильтр владения, использующий недоверенный ID из body/params/formData |
| `PG-NEXT-005` | Next.js | HIGH | CWE-942 | Wildcard CORS + `Allow-Credentials: true` или open redirect из `searchParams` |
| `PG-NEXT-006` | Next.js | HIGH | CWE-79 | Небезопасная вставка сырого HTML, динамическое выполнение кода, небезопасный raw SQL или интерполяция |
| `PG-MCP-001` | MCP Config | CRITICAL | CWE-798 | Захардкоженные ключи/токены в блоках `env` закоммиченных JSON-конфигов MCP/агентов |
| `PG-MCP-002` | MCP Config | MEDIUM | CWE-829 | Незакреплённый пакет `npx -y <pkg>` без `@version` в аргументах MCP |
| `PG-MCP-003` | MCP Config | HIGH | CWE-250 | `--dangerously-skip-permissions` или разрешение `Bash(*)` в общем конфиге агента |
| `PG-MCP-004` | MCP Config | HIGH | CWE-319 | Нешифрованный удалённый `http://` URL MCP-сервера (кроме loopback) или захардкоженный заголовок авторизации |

## Настройка MCP-сервера (Claude Code / Cursor / Antigravity)

Добавь в `.mcp.json` (ID в Official MCP Registry: `io.github.zaca-afk/patchguard`; в репозитории также лежат `glama.json`, `server.json` и скилл для агентов `npx skills add zaca-afk/patchguard`):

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

Инструменты по JSON-RPC 2.0 (`protocolVersion: "2024-11-05"`):
- `scan_repository` — полный скан по 25 правилам (опциональный фильтр `categories`)
- `check_supabase_rls` — аудит SQL-миграций, `initPlan` и динамического SQL
- `check_edge_functions` — аудит Supabase Edge Functions + `config.toml`
- `check_secrets_and_mcp` — секреты, JWT, `.env` и JSON-конфиги MCP
- `generate_rls_fix_sql` — dry-run генерация детерминированной SQL-миграции исправлений

### Попробовать на Glama

Просмотрите 5 инструментов MCP PatchGuard, оценку качества или протестируйте сервер онлайн через [MCP Inspector](https://glama.ai/mcp/inspector) на [странице Glama](https://glama.ai/mcp/servers/zaca-afk/patchguard).

[![PatchGuard MCP server](https://glama.ai/mcp/servers/zaca-afk/patchguard/badges/card.svg)](https://glama.ai/mcp/servers/zaca-afk/patchguard)

## GitHub Action

Опубликован в **[GitHub Marketplace](https://github.com/marketplace/actions/patchguard-security-pr-guard)**. Работает за один проход без интерполяции shell (`env:` -> `bin/action-entrypoint.mjs`) и автоматически добавляет Markdown-сводку в `GITHUB_STEP_SUMMARY` (`write-summary: 'true'`). Поддерживает `since` для проверки только диффа PR наряду с `baseline` и `sarif-file`.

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

## Бесплатная версия vs Pro

| Возможность | Open Source (MIT) | Pro PR-Guard ($29/мес) | Founding Pass ($99/год) |
| --- | --- | --- | --- |
| CLI на 25 правил, Action, SARIF, 5 MCP-инструментов | Включено | Включено | Включено |
| `--baseline`, `--since`, фиксер SQL/`.gitignore` | Включено | Включено | Включено |
| Настройка PR-бота и SARIF под ключ | — | Включено (до 10 репо) | Включено (на год) |
| Алерты об утечках в Telegram/Slack | — | Включено | Включено |
| Приоритетные запросы на свои правила | — | — | Включено |

**Подписка:** [PatchGuard Pro ($29/мес) и Founding Pass ($99/год) — карта через веб](https://web.tribute.tg/s/1h7K) · [Карта и крипто/TON через Telegram](https://t.me/tribute/app?startapp=s1h7K)

## Спонсор

<table>
  <tr>
    <td width="164" align="center">
      <a href="https://t.me/ALTUSHKA_VPN_BOT">
        <img src="assets/altushka-vpn-qr.jpg" width="148" alt="QR-код @ALTUSHKA_VPN_BOT" />
      </a>
    </td>
    <td>
      <strong>ALTUSHKA VPN — <a href="https://t.me/ALTUSHKA_VPN_BOT">@ALTUSHKA_VPN_BOT</a></strong><br /><br />
      Стабильный VPN с низкой задержкой для Claude Code, Cursor, Supabase, GitHub и npm.<br />
      Моментальная настройка прямо в Telegram — откройте <a href="https://t.me/ALTUSHKA_VPN_BOT">t.me/ALTUSHKA_VPN_BOT</a> или отсканируйте QR-код.
    </td>
  </tr>
</table>

## Лицензия

MIT — см. [LICENSE](LICENSE).
