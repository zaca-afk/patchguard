// Checks Supabase Edge Functions (supabase/functions/**) and supabase/config.toml
// for unauthenticated service_role / sb_secret access (PG-EDGE-001).

const EDGE_FN_PATH_RE = /(?:^|\/)supabase\/functions\/([^/]+)\/.*\.(?:ts|js|mts|mjs)$/i;
const CONFIG_TOML_RE = /(?:^|\/)supabase\/config\.toml$/i;

const SERVICE_ROLE_REF_RE = new RegExp(
  'SUPABASE_SERVICE_ROLE_KEY|sb_' + 'secret_|service_' + 'role',
  'i'
);

const AUTH_OR_WEBHOOK_GUARD_RE =
  /\b(?:getUser|jwtVerify|verifyJwt|verifyToken|requireAuth|validateSession|constructEvent|createHmac|timingSafeEqual|verifyWebhook)\b|x-telegram-bot-api-secret-token|stripe-signature|paddle-signature|webhook-signature|svix-signature|x-hub-signature|x-webhook-secret/i;

const AUTH_HEADER_CHECK_RE = /headers\.get\s*\(\s*['"]authorization['"]\s*\)/i;

function lineOfIndex(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function parseVerifyJwtFalseFunctions(files) {
  const disabled = new Set();
  for (const file of files) {
    if (!CONFIG_TOML_RE.test(file.path)) continue;
    const lines = file.content.split(/\r?\n/);
    let currentFn = null;
    for (const raw of lines) {
      const line = raw.replace(/#.*$/, '').trim();
      const secMatch = /^\[functions\.([A-Za-z0-9_-]+)\]$/.exec(line);
      if (secMatch) {
        currentFn = secMatch[1].toLowerCase();
        continue;
      }
      if (line.startsWith('[')) {
        currentFn = null;
        continue;
      }
      if (currentFn && /^verify_jwt\s*=\s*false\b/i.test(line)) {
        disabled.add(currentFn);
      }
    }
  }
  return disabled;
}

export function checkEdgeFunctions(files) {
  const findings = [];
  const verifyJwtOff = parseVerifyJwtFalseFunctions(files);

  for (const file of files) {
    const match = EDGE_FN_PATH_RE.exec(file.path);
    if (!match) continue;
    const fnName = match[1].toLowerCase();
    if (fnName === '_shared' || fnName.startsWith('.')) continue;

    const content = file.content;
    const srMatch = SERVICE_ROLE_REF_RE.exec(content);
    if (!srMatch) continue;

    const hasStrongGuard = AUTH_OR_WEBHOOK_GUARD_RE.test(content);
    const hasAuthHeader = AUTH_HEADER_CHECK_RE.test(content);
    const jwtDisabled = verifyJwtOff.has(fnName);

    // Flag if service_role is used without verified auth/signature guard,
    // OR if verify_jwt = false without explicit auth/signature verification.
    if (!hasStrongGuard || (jwtDisabled && !hasStrongGuard && !hasAuthHeader)) {
      const line = lineOfIndex(content, srMatch.index);
      const lines = content.split(/\r?\n/);
      const reasonSuffix = jwtDisabled
        ? ` Additionally, supabase/config.toml sets verify_jwt = false for "${match[1]}".`
        : '';
      findings.push({
        ruleId: 'PG-EDGE-001',
        severity: 'CRITICAL',
        cwe: 'CWE-306',
        title: jwtDisabled
          ? 'Public Edge Function (verify_jwt = false) uses service_role key without auth'
          : 'Edge Function uses service_role key without verifying caller identity',
        file: file.path,
        line,
        evidence: (lines[line - 1] || '').trim().slice(0, 120),
        message: `Supabase Edge Function "${match[1]}" uses privileged service_role access without verifying caller JWT (getUser/jwtVerify) or webhook signature.${reasonSuffix}`,
        remediation: `Validate the Authorization header with supabase.auth.getUser(token) (or verify HMAC webhook signature with timingSafeEqual) before creating/using a service_role client, and keep verify_jwt = true unless strictly required.`,
        meta: { fnName: match[1], verifyJwtDisabled: jwtDisabled },
      });
    }
  }

  return findings;
}
