// Secrets, offline JWT role decoding, client env leakage, and .env/.gitignore hygiene.

const PLACEHOLDER_RE =
  /(your[_-]|example|placeholder|changeme|replace[_-]?me|dummy|sample|000000|xxxxxx|\.\.\.|<your|\$\{)/i;

// Build regex patterns via concatenation so source files never trigger self-scan.
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g;
const SERVICE_ROLE_TOKEN = 'service_' + 'role';
const SB_SECRET_PREFIX = 'sb_' + 'secret_';
const PUBLIC_SERVICE_ROLE_RE = new RegExp(
  '(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SERVICE_ROLE|' + 'SB_SECRET)',
  'i'
);
const PUBLIC_SB_SECRET_LIT_RE = new RegExp(
  '(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*\\s*[:=]\\s*[\'"`]' + SB_SECRET_PREFIX + '[A-Za-z0-9_-]{8,}',
  'i'
);
const SB_SECRET_LIT_RE = new RegExp(SB_SECRET_PREFIX + '[A-Za-z0-9_-]{8,}');
const SERVICE_ROLE_ENV_RE = /\bSUPABASE_SERVICE_ROLE_KEY\b/;

const PROVIDER_PATTERNS = [
  { name: 'Anthropic API key', re: new RegExp('sk-' + 'ant-api03-[A-Za-z0-9_-]{20,}', 'g') },
  { name: 'Anthropic API key', re: new RegExp('sk-' + 'ant-[A-Za-z0-9_-]{20,}', 'g') },
  { name: 'OpenAI project key', re: new RegExp('sk-' + 'proj-[A-Za-z0-9_-]{20,}', 'g') },
  { name: 'Stripe live secret key', re: new RegExp('sk_' + 'live_[A-Za-z0-9]{16,}', 'g') },
  { name: 'Stripe webhook secret', re: new RegExp('wh' + 'sec_[A-Za-z0-9]{16,}', 'g') },
  { name: 'GitHub classic PAT', re: new RegExp('gh' + 'p_[A-Za-z0-9]{20,}', 'g') },
  { name: 'GitHub fine-grained PAT', re: new RegExp('github_' + 'pat_[A-Za-z0-9_]{20,}', 'g') },
  { name: 'AWS access key ID', re: new RegExp('AK' + 'IA[0-9A-Z]{16}', 'g') },
  { name: 'Google API key', re: new RegExp('AI' + 'zaSy[A-Za-z0-9_-]{20,}', 'g') },
  { name: 'Telegram bot token', re: new RegExp('\\b\\d{8,10}:' + 'AA[A-Za-z0-9_-]{20,}\\b', 'g') },
];

const CLIENT_DIRECTIVE_RE = /^\s*(?:\/\/[^\n]*\n|\/\*[\s\S]*?\*\/\s*)*['"]use client['"]\s*;?/;
const SENSITIVE_ENV_KEY_RE =
  /^[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|DATABASE_URL|CONNECTION_STRING|SERVICE_ROLE|PRIVATE)[A-Z0-9_]*$/;

function redact(val) {
  if (val.length <= 12) return val.slice(0, 3) + '***';
  return `${val.slice(0, 7)}...${val.slice(-4)}`;
}

function isPlaceholder(val) {
  if (!val) return true;
  if (PLACEHOLDER_RE.test(val)) return true;
  if (/^[xX*_-]+$/.test(val)) return true;
  return false;
}

function decodeJwtPayload(token) {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const json = Buffer.from(parts[1], 'base64url').toString('utf8');
    return JSON.parse(json);
  } catch {
    return null;
  }
}

function isRealEnvFile(relPath) {
  const base = relPath.split('/').pop() || '';
  if (!base.startsWith('.env')) return false;
  if (/^\.env\.(example|sample|template|dist|schema)$/i.test(base)) return false;
  return /^\.env(\.[a-zA-Z0-9_-]+)?$/.test(base);
}

function hasGitignoreEnvProtection(gitignoreContent) {
  const lines = gitignoreContent
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));
  return lines.some((l) => /^\.?env\*?$/i.test(l) || /^\.env(?:\.\*)?$/i.test(l) || l === '.env*' || l === '.env.*' || l === '*.env');
}

function isClientComponentPath(relPath) {
  return /(?:^|\/)(?:components|hooks)\//i.test(relPath);
}

function isCodeFile(relPath) {
  return /\.(?:js|jsx|ts|tsx|mjs|cjs)$/i.test(relPath);
}

export function checkSecrets(files, rootFiles = {}) {
  const findings = [];
  const hasRealEnv = files.some((f) => isRealEnvFile(f.path));

  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    const isClientDirective = isCodeFile(file.path) && CLIENT_DIRECTIVE_RE.test(file.content);
    const inClientDir = isCodeFile(file.path) && isClientComponentPath(file.path);

    // Track per-line provider hits to avoid duplicate Anthropic regex hits on same line
    const seenLineProvider = new Set();

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      const lineNo = i + 1;

      // PG-SEC-001: Offline Base64URL JWT decode, flag ONLY role === 'service_role'
      JWT_RE.lastIndex = 0;
      let jm;
      while ((jm = JWT_RE.exec(lineText)) !== null) {
        const token = jm[0];
        const payload = decodeJwtPayload(token);
        if (payload && payload.role === SERVICE_ROLE_TOKEN) {
          findings.push({
            ruleId: 'PG-SEC-001',
            severity: 'CRITICAL',
            cwe: 'CWE-798',
            title: 'Hardcoded Supabase service_role JWT detected',
            file: file.path,
            line: lineNo,
            evidence: redact(token),
            message: `Decoded JWT payload contains role="${SERVICE_ROLE_TOKEN}" (bypasses all Row Level Security).`,
            remediation: `Rotate the service_role key in Supabase Dashboard immediately and load it exclusively from server-side environment variables.`,
          });
        }
      }

      // PG-SEC-002: service_role / sb_secret leaked to client prefix or "use client" module
      if (
        PUBLIC_SERVICE_ROLE_RE.test(lineText) ||
        PUBLIC_SB_SECRET_LIT_RE.test(lineText) ||
        (isClientDirective && (SERVICE_ROLE_ENV_RE.test(lineText) || SB_SECRET_LIT_RE.test(lineText)))
      ) {
        findings.push({
          ruleId: 'PG-SEC-002',
          severity: 'CRITICAL',
          cwe: 'CWE-200',
          title: 'Supabase privileged key exposed to client bundle',
          file: file.path,
          line: lineNo,
          evidence: lineText.trim().slice(0, 120),
          message: `Privileged Supabase secret key is prefixed with NEXT_PUBLIC_/VITE_ or referenced inside a "use client" file.`,
          remediation: `Remove NEXT_PUBLIC_/VITE_ prefix and move privileged Supabase client calls into Server Actions or Route Handlers.`,
        });
      }

      // PG-SEC-003: Provider API secrets & tokens
      for (const pat of PROVIDER_PATTERNS) {
        pat.re.lastIndex = 0;
        let pm;
        while ((pm = pat.re.exec(lineText)) !== null) {
          const val = pm[0];
          if (isPlaceholder(val)) continue;
          const dedupKey = `${lineNo}:${pat.name}:${val}`;
          if (seenLineProvider.has(dedupKey)) continue;
          seenLineProvider.add(dedupKey);
          findings.push({
            ruleId: 'PG-SEC-003',
            severity: 'CRITICAL',
            cwe: 'CWE-798',
            title: `Hardcoded ${pat.name} detected`,
            file: file.path,
            line: lineNo,
            evidence: redact(val),
            message: `Literal ${pat.name} found in repository source.`,
            remediation: `Revoke and rotate this credential immediately, then inject it via environment variables or a secret manager.`,
          });
        }
      }

      // PG-SEC-005: createClient with privileged key in components/hooks OR returning env secrets in JSON
      if (
        (inClientDir || isClientDirective) &&
        /createClient\s*\(/.test(lineText) &&
        (SERVICE_ROLE_ENV_RE.test(lineText) || SB_SECRET_LIT_RE.test(lineText) || new RegExp(SERVICE_ROLE_TOKEN, 'i').test(lineText))
      ) {
        findings.push({
          ruleId: 'PG-SEC-005',
          severity: 'HIGH',
          cwe: 'CWE-200',
          title: 'Privileged Supabase client initialized inside client layer',
          file: file.path,
          line: lineNo,
          evidence: lineText.trim().slice(0, 120),
          message: `createClient() is invoked with a service_role/secret key inside client-layer code (${file.path}).`,
          remediation: `Use the anon/publishable key with RLS in browser code and move admin createClient() calls to server-only modules.`,
        });
      }

      if (
        isCodeFile(file.path) &&
        /(?:NextResponse|Response|res)\.json\s*\([^)]*process\.env\.(?!NEXT_PUBLIC_|NODE_ENV|VERCEL_ENV)[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|DATABASE_URL)/i.test(
          lineText
        )
      ) {
        findings.push({
          ruleId: 'PG-SEC-005',
          severity: 'HIGH',
          cwe: 'CWE-200',
          title: 'Server environment secret returned in JSON response',
          file: file.path,
          line: lineNo,
          evidence: lineText.trim().slice(0, 120),
          message: `API response directly serializes a server-side process.env secret.`,
          remediation: `Remove all process.env secrets from HTTP JSON responses and expose only non-sensitive public configuration.`,
        });
      }
    }

    // Check multiline createClient(...) in components/ or hooks/
    if ((inClientDir || isClientDirective) && /createClient\s*\([\s\S]{0,240}(?:SUPABASE_SERVICE_ROLE_KEY|sb_secret_|service_role)/i.test(file.content)) {
      const m = /createClient\s*\([\s\S]{0,240}(?:SUPABASE_SERVICE_ROLE_KEY|sb_secret_|service_role)/i.exec(file.content);
      if (m) {
        const lineNo = file.content.slice(0, m.index).split('\n').length;
        const already = findings.some(
          (f) => f.ruleId === 'PG-SEC-005' && f.file === file.path && f.line === lineNo
        );
        if (!already) {
          findings.push({
            ruleId: 'PG-SEC-005',
            severity: 'HIGH',
            cwe: 'CWE-200',
            title: 'Privileged Supabase client initialized inside client layer',
            file: file.path,
            line: lineNo,
            evidence: m[0].replace(/\s+/g, ' ').slice(0, 120),
            message: `createClient() is invoked with a service_role/secret key inside client-layer code (${file.path}).`,
            remediation: `Use the anon/publishable key with RLS in browser code and move admin createClient() calls to server-only modules.`,
          });
        }
      }
    }

    // PG-SEC-004 (part A): Committed real .env file containing non-placeholder secrets
    if (isRealEnvFile(file.path)) {
      for (let i = 0; i < lines.length; i++) {
        const raw = lines[i].trim();
        if (!raw || raw.startsWith('#')) continue;
        const eqIdx = raw.indexOf('=');
        if (eqIdx === -1) continue;
        const key = raw.slice(0, eqIdx).trim();
        const val = raw.slice(eqIdx + 1).trim().replace(/^['"]|['"]$/g, '');
        if (!SENSITIVE_ENV_KEY_RE.test(key)) continue;
        if (val.length >= 12 && !isPlaceholder(val)) {
          findings.push({
            ruleId: 'PG-SEC-004',
            severity: 'HIGH',
            cwe: 'CWE-312',
            title: 'Committed .env file contains non-placeholder secret',
            file: file.path,
            line: i + 1,
            evidence: `${key}=${redact(val)}`,
            message: `Environment file ${file.path} stores a live-looking value for ${key}.`,
            remediation: `Add .env and .env.local to .gitignore, remove tracked .env files from git history, and rotate exposed keys.`,
          });
        }
      }
    }
  }

  // PG-SEC-004 (part B): Missing .env / .env.local ignore rule in .gitignore
  const gitignore = rootFiles['.gitignore'];
  if (gitignore !== undefined) {
    if (!hasGitignoreEnvProtection(gitignore)) {
      findings.push({
        ruleId: 'PG-SEC-004',
        severity: 'HIGH',
        cwe: 'CWE-312',
        title: '.gitignore does not ignore .env files',
        file: '.gitignore',
        line: 1,
        evidence: 'Missing .env / .env.local ignore entries',
        message: `.gitignore is present but does not exclude .env and .env.local from version control.`,
        remediation: `Add ".env" and ".env*.local" (or ".env*") to .gitignore.`,
      });
    }
  } else if (hasRealEnv) {
    const envFile = files.find((f) => isRealEnvFile(f.path));
    findings.push({
      ruleId: 'PG-SEC-004',
      severity: 'HIGH',
      cwe: 'CWE-312',
      title: 'Missing .gitignore while .env file exists',
      file: envFile ? envFile.path : '.gitignore',
      line: 1,
      evidence: 'No .gitignore found alongside .env file',
      message: `A real environment file exists in the repository without a .gitignore excluding .env files.`,
      remediation: `Create .gitignore containing .env, .env.local, and .env.*.local.`,
    });
  }

  return findings;
}
