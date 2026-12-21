// Next.js / Supabase server auth, API routes, webhooks, IDOR, CORS/redirect, XSS/SQLi checks.

const CODE_EXT_RE = /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i;
const CLIENT_DIRECTIVE_RE = /^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use client['"]\s*;?/;
const SERVER_ACTION_DIRECTIVE_RE = /^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use server['"]\s*;?/;
const AUTH_GUARD_RE =
  /\b(?:getUser|auth\s*\(|getServerSession|requireAuth|verifyToken|currentUser|requireUser|validateSession)\b/;
const WEBHOOK_PATH_RE = /webhook/i;
const PUBLIC_API_EXCLUSION_RE = /(?:webhook|\/auth\/|\/login|\/signup|\/register|\/health|\/ping)/i;
const WEBHOOK_SIG_RE =
  /\b(?:constructEvent|createHmac|timingSafeEqual|verifyWebhook)\b|x-telegram-bot-api-secret-token|stripe-signature|paddle-signature|webhook-signature|svix-signature|x-hub-signature/i;
const DB_WRITE_RE = /\.(?:insert|update|delete|upsert|create|createMany|updateMany|deleteMany)\s*\(/;

function lineOfIndex(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isServerContext(relPath, content) {
  const norm = relPath.toLowerCase();
  if (CLIENT_DIRECTIVE_RE.test(content)) return false;
  if (SERVER_ACTION_DIRECTIVE_RE.test(content)) return true;
  if (/(?:^|\/)middleware\.(?:ts|js|mjs|cjs)$/.test(norm)) return true;
  if (/(?:^|\/)(?:src\/)?(?:app\/api|pages\/api)\//.test(norm)) return true;
  if (/(?:^|\/)(?:src\/)?app\//.test(norm)) return true;
  return false;
}

function isRouteHandler(relPath) {
  return /(?:^|\/)(?:src\/)?app\/.*\/route\.(?:ts|js|mjs|cjs)$/i.test(relPath);
}

function isPagesApi(relPath) {
  return /(?:^|\/)(?:src\/)?pages\/api\/.*\.(?:ts|js|mjs|cjs)$/i.test(relPath);
}

export function checkNextjs(files) {
  const findings = [];

  for (const file of files) {
    if (!CODE_EXT_RE.test(file.path)) continue;
    const content = file.content;
    const lines = content.split(/\r?\n/);
    const isClient = CLIENT_DIRECTIVE_RE.test(content);
    const isServerAction = !isClient && SERVER_ACTION_DIRECTIVE_RE.test(content);
    const inServer = isServerContext(file.path, content);
    const routeHandler = isRouteHandler(file.path);
    const pagesApi = isPagesApi(file.path);
    const isWebhook = WEBHOOK_PATH_RE.test(file.path);

    // PG-NEXT-001: getSession() in server contexts
    if (inServer) {
      const getSessionRe = /\.auth\.getSession\s*\(\s*\)/g;
      let m;
      while ((m = getSessionRe.exec(content)) !== null) {
        const line = lineOfIndex(content, m.index);
        findings.push({
          ruleId: 'PG-NEXT-001',
          severity: 'CRITICAL',
          cwe: 'CWE-287',
          title: 'Insecure supabase.auth.getSession() on server',
          file: file.path,
          line,
          evidence: lines[line - 1].trim().slice(0, 120),
          message: `getSession() trusts unverified cookie payload in server context (${file.path}).`,
          remediation: `Replace supabase.auth.getSession() with supabase.auth.getUser() to revalidate the JWT against Supabase Auth.`,
        });
      }
    }

    // PG-NEXT-002: Unauthenticated mutating route handler or Server Action DB write
    if (routeHandler && !PUBLIC_API_EXCLUSION_RE.test(file.path)) {
      const mutRe = /\bexport\s+(?:async\s+)?function\s+(POST|PUT|PATCH|DELETE)\b/g;
      let m;
      while ((m = mutRe.exec(content)) !== null) {
        if (!AUTH_GUARD_RE.test(content)) {
          const line = lineOfIndex(content, m.index);
          findings.push({
            ruleId: 'PG-NEXT-002',
            severity: 'CRITICAL',
            cwe: 'CWE-306',
            title: `Unauthenticated ${m[1]} API route handler`,
            file: file.path,
            line,
            evidence: lines[line - 1].trim().slice(0, 120),
            message: `Mutating route handler (${m[1]}) contains no recognized authentication guard (getUser, auth(), getServerSession, requireAuth, verifyToken).`,
            remediation: `Verify the caller identity at the start of the handler and return 401 Unauthorized when missing.`,
          });
        }
      }
    } else if (pagesApi && !PUBLIC_API_EXCLUSION_RE.test(file.path)) {
      if (/req\.method\s*===?\s*['"](POST|PUT|PATCH|DELETE)['"]/.test(content) && !AUTH_GUARD_RE.test(content)) {
        const idx = content.search(/req\.method\s*===?\s*['"](POST|PUT|PATCH|DELETE)['"]/);
        const line = lineOfIndex(content, idx);
        findings.push({
          ruleId: 'PG-NEXT-002',
          severity: 'CRITICAL',
          cwe: 'CWE-306',
          title: 'Unauthenticated mutating Pages API route',
          file: file.path,
          line,
          evidence: lines[line - 1].trim().slice(0, 120),
          message: `Pages API route handles mutating HTTP methods without an auth guard.`,
          remediation: `Verify the session/token server-side before processing mutations.`,
        });
      }
    }

    if (isServerAction && DB_WRITE_RE.test(content) && !AUTH_GUARD_RE.test(content)) {
      const idx = content.search(DB_WRITE_RE);
      const line = lineOfIndex(content, idx);
      findings.push({
        ruleId: 'PG-NEXT-002',
        severity: 'CRITICAL',
        cwe: 'CWE-306',
        title: 'Unauthenticated Server Action performs database write',
        file: file.path,
        line,
        evidence: lines[line - 1].trim().slice(0, 120),
        message: `"use server" module executes a database mutation without checking caller auth (getUser / auth() / requireAuth).`,
        remediation: `Authenticate the user inside every exported Server Action before running DB inserts/updates/deletes.`,
      });
    }

    // PG-NEXT-003: Webhook parses JSON without signature verification
    if (isWebhook && (routeHandler || pagesApi || /export\s+(?:async\s+)?function\s+POST\b/.test(content))) {
      const jsonParseMatch = /\b(?:req|request)\.json\s*\(\s*\)/.exec(content);
      if (jsonParseMatch && !WEBHOOK_SIG_RE.test(content)) {
        const line = lineOfIndex(content, jsonParseMatch.index);
        findings.push({
          ruleId: 'PG-NEXT-003',
          severity: 'CRITICAL',
          cwe: 'CWE-345',
          title: 'Webhook handler lacks signature verification',
          file: file.path,
          line,
          evidence: lines[line - 1].trim().slice(0, 120),
          message: `Webhook parses JSON directly without verifying provider signature (constructEvent, createHmac, timingSafeEqual, or secret token header).`,
          remediation: `Read the raw body via request.text() and verify the HMAC/signature header with a constant-time check before trusting events.`,
        });
      }
    }

    // PG-NEXT-004: IDOR via untrusted user_id / owner_id / org_id in .eq(...)
    const idorRe =
      /\.eq\s*\(\s*['"](?:user_id|owner_id|org_id|account_id)['"]\s*,\s*(?:body|req\.body|payload|params|searchParams|query|input|data)\s*(?:\.|\?\.)\s*(?:user_?[iI]d|owner_?[iI]d|org_?[iI]d|account_?[iI]d|id)\b/g;
    let idorMatch;
    while ((idorMatch = idorRe.exec(content)) !== null) {
      const line = lineOfIndex(content, idorMatch.index);
      findings.push({
        ruleId: 'PG-NEXT-004',
        severity: 'HIGH',
        cwe: 'CWE-639',
        title: 'Potential IDOR using client-supplied user/owner identifier',
        file: file.path,
        line,
        evidence: idorMatch[0].slice(0, 120),
        message: `Query scopes ownership column using untrusted request input instead of the authenticated user ID.`,
        remediation: `Derive the owner identifier from the verified server session (e.g., user.id from getUser()) rather than request body/params.`,
      });
    }

    const idorFormRe =
      /\.eq\s*\(\s*['"](?:user_id|owner_id|org_id|account_id)['"]\s*,\s*formData\.get\s*\(\s*['"](?:user_id|owner_id|org_id|account_id)['"]\s*\)/g;
    let idorFm;
    while ((idorFm = idorFormRe.exec(content)) !== null) {
      const line = lineOfIndex(content, idorFm.index);
      findings.push({
        ruleId: 'PG-NEXT-004',
        severity: 'HIGH',
        cwe: 'CWE-639',
        title: 'Potential IDOR using FormData ownership identifier',
        file: file.path,
        line,
        evidence: idorFm[0].slice(0, 120),
        message: `Database query filters ownership using client-controlled formData.get(...).`,
        remediation: `Always use verified server-side user.id for ownership filtering.`,
      });
    }

    // PG-NEXT-005 (A): CORS wildcard + credentials true
    const hasWildcardOrigin = /['"]Access-Control-Allow-Origin['"]\s*:\s*['"]\*['"]/i.test(content);
    const hasAllowCredentials = /['"]Access-Control-Allow-Credentials['"]\s*:\s*['"]?true['"]?/i.test(content);
    if (hasWildcardOrigin && hasAllowCredentials) {
      const idx = content.search(/['"]Access-Control-Allow-Origin['"]/i);
      const line = lineOfIndex(content, idx);
      findings.push({
        ruleId: 'PG-NEXT-005',
        severity: 'HIGH',
        cwe: 'CWE-942',
        title: 'Wildcard CORS origin combined with Allow-Credentials',
        file: file.path,
        line,
        evidence: lines[line - 1].trim().slice(0, 120),
        message: `Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true is insecure and overly permissive.`,
        remediation: `Echo only explicitly allow-listed origins when credentials are enabled.`,
      });
    }

    // PG-NEXT-005 (B): Open redirect directly using searchParams.get(...)
    const openRedirectRe =
      /(?:NextResponse\.redirect|\bredirect)\s*\(\s*(?:(?:req|request)\.nextUrl\.|url\.)?searchParams\.get\s*\(/g;
    let redirMatch;
    while ((redirMatch = openRedirectRe.exec(content)) !== null) {
      const line = lineOfIndex(content, redirMatch.index);
      findings.push({
        ruleId: 'PG-NEXT-005',
        severity: 'HIGH',
        cwe: 'CWE-601',
        title: 'Open redirect from unvalidated searchParams value',
        file: file.path,
        line,
        evidence: lines[line - 1].trim().slice(0, 120),
        message: `Redirect target is passed directly from query parameters without host/path allow-listing.`,
        remediation: `Validate redirect targets to allow only relative paths starting with "/" (and not "//") or an explicit origin allowlist.`,
      });
    }

    // PG-NEXT-006: XSS / dynamic code execution / raw SQL interpolation
    // Build patterns via concatenation so rule definitions do not self-trigger.
    const xssChecks = [
      { re: new RegExp('\\b' + 'dangerously' + 'SetInnerHTML\\b', 'g'), msg: 'Unsafe raw HTML prop can introduce XSS when fed unsanitized HTML.' },
      { re: new RegExp('\\b' + 'ev' + 'al\\s*\\(', 'g'), msg: 'Dynamic code evaluation executes arbitrary code at runtime.' },
      { re: new RegExp('\\bnew\\s+' + 'Func' + 'tion\\s*\\(', 'g'), msg: 'Dynamic Function constructor compiles executable code at runtime.' },
      { re: new RegExp('\\$(?:queryRaw' + 'Unsafe|executeRaw' + 'Unsafe)\\s*\\(', 'g'), msg: 'Unsafe raw SQL API invites SQL injection.' },
    ];
    for (const check of xssChecks) {
      check.re.lastIndex = 0;
      let xm;
      while ((xm = check.re.exec(content)) !== null) {
        const line = lineOfIndex(content, xm.index);
        if (/^\s*\/\//.test(lines[line - 1] || '')) continue;
        findings.push({
          ruleId: 'PG-NEXT-006',
          severity: 'HIGH',
          cwe: 'CWE-79',
          title: 'Dangerous DOM/eval/raw-SQL sink detected',
          file: file.path,
          line,
          evidence: lines[line - 1].trim().slice(0, 120),
          message: check.msg,
          remediation: `Eliminate dynamic code execution / unsanitized HTML sinks; use parameterized queries and framework auto-escaping.`,
        });
      }
    }

    // Template-literal raw SQL interpolation requiring SQL clause syntax (avoids matching English "Update")
    const rawSqlInterpRe =
      /`[^`]*\b(?:SELECT\s+[\s\S]{1,120}\bFROM|INSERT\s+INTO\s+[A-Za-z0-9_."]+|UPDATE\s+[A-Za-z0-9_."]+\s+SET|DELETE\s+FROM\s+[A-Za-z0-9_."]+)\b[^`]*\$\{/gi;
    let sqli;
    while ((sqli = rawSqlInterpRe.exec(content)) !== null) {
      const line = lineOfIndex(content, sqli.index);
      if (/^\s*\/\//.test(lines[line - 1] || '')) continue;
      findings.push({
        ruleId: 'PG-NEXT-006',
        severity: 'HIGH',
        cwe: 'CWE-89',
        title: 'Raw SQL template interpolation detected',
        file: file.path,
        line,
        evidence: lines[line - 1].trim().slice(0, 120),
        message: `SQL keyword statement interpolates a runtime expression inside a template literal.`,
        remediation: `Use parameterized queries or Supabase query builder methods instead of string interpolation.`,
      });
    }
  }

  return findings;
}
