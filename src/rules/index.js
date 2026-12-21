import { checkSupabaseSql } from './supabaseSql.js';
import { checkEdgeFunctions } from './edgeFunctions.js';
import { checkSecrets } from './secrets.js';
import { checkNextjs } from './nextjs.js';
import { checkMcpConfig } from './mcpConfig.js';

export const RULE_CATALOG = [
  // Supabase SQL (9)
  { id: 'PG-SQL-001', category: 'supabase-sql', severity: 'CRITICAL', cwe: 'CWE-862', summary: 'CREATE TABLE in public/unqualified schema without ENABLE ROW LEVEL SECURITY across migrations' },
  { id: 'PG-SQL-002', category: 'supabase-sql', severity: 'CRITICAL', cwe: 'CWE-284', summary: 'Permissive USING (true) / WITH CHECK (true) RLS policy without auth.uid()' },
  { id: 'PG-SQL-003', category: 'supabase-sql', severity: 'CRITICAL', cwe: 'CWE-269', summary: 'Client-editable user_metadata / raw_user_meta_data used in RLS or auth.jwt() check' },
  { id: 'PG-SQL-004', category: 'supabase-sql', severity: 'HIGH', cwe: 'CWE-426', summary: 'SECURITY DEFINER function missing SET search_path' },
  { id: 'PG-SQL-005', category: 'supabase-sql', severity: 'HIGH', cwe: 'CWE-732', summary: 'GRANT ALL or write privileges (INSERT/UPDATE/DELETE) to anon/public' },
  { id: 'PG-SQL-006', category: 'supabase-sql', severity: 'HIGH', cwe: 'CWE-732', summary: 'Public storage.buckets insert or permissive storage.objects write policy without auth.uid()' },
  { id: 'PG-SQL-007', category: 'supabase-sql', severity: 'MEDIUM', cwe: 'CWE-863', summary: 'CREATE VIEW without security_invoker = true' },
  { id: 'PG-SQL-008', category: 'supabase-sql', severity: 'MEDIUM', cwe: 'CWE-400', summary: 'Unwrapped auth.uid() or auth.jwt() in RLS policy causes per-row re-evaluation (wrap in (select ...))' },
  { id: 'PG-SQL-009', category: 'supabase-sql', severity: 'CRITICAL', cwe: 'CWE-89', summary: 'Dynamic SQL execution function (EXECUTE / exec_sql) callable without REVOKE EXECUTE FROM PUBLIC, anon' },
  // Edge Functions (1)
  { id: 'PG-EDGE-001', category: 'edge-functions', severity: 'CRITICAL', cwe: 'CWE-306', summary: 'Supabase Edge Function uses service_role key without caller JWT or webhook signature verification' },
  // Secrets & Env (5)
  { id: 'PG-SEC-001', category: 'secrets', severity: 'CRITICAL', cwe: 'CWE-798', summary: 'Offline Base64URL JWT decode matching role === service_role (ignores anon)' },
  { id: 'PG-SEC-002', category: 'secrets', severity: 'CRITICAL', cwe: 'CWE-200', summary: 'SUPABASE_SERVICE_ROLE_KEY or sb_secret exposed via NEXT_PUBLIC_/VITE_ or use client' },
  { id: 'PG-SEC-003', category: 'secrets', severity: 'CRITICAL', cwe: 'CWE-798', summary: 'Hardcoded provider secret literals (Anthropic, OpenAI, Stripe, GitHub, AWS, Google, Telegram)' },
  { id: 'PG-SEC-004', category: 'secrets', severity: 'HIGH', cwe: 'CWE-312', summary: 'Committed .env secret values or missing .env/.env.local in .gitignore' },
  { id: 'PG-SEC-005', category: 'secrets', severity: 'HIGH', cwe: 'CWE-200', summary: 'Privileged createClient in components/hooks or returning process.env secrets in JSON' },
  // Next.js / API / Auth (6)
  { id: 'PG-NEXT-001', category: 'nextjs', severity: 'CRITICAL', cwe: 'CWE-287', summary: 'supabase.auth.getSession() in Server Components, API routes, Server Actions, or middleware' },
  { id: 'PG-NEXT-002', category: 'nextjs', severity: 'CRITICAL', cwe: 'CWE-306', summary: 'Mutating API route or Server Action DB write missing auth guard' },
  { id: 'PG-NEXT-003', category: 'nextjs', severity: 'CRITICAL', cwe: 'CWE-345', summary: 'Webhook handler parsing JSON without signature verification' },
  { id: 'PG-NEXT-004', category: 'nextjs', severity: 'HIGH', cwe: 'CWE-639', summary: 'IDOR ownership filter using untrusted request body/params/formData' },
  { id: 'PG-NEXT-005', category: 'nextjs', severity: 'HIGH', cwe: 'CWE-942', summary: 'Wildcard CORS with Allow-Credentials or open redirect from searchParams' },
  { id: 'PG-NEXT-006', category: 'nextjs', severity: 'HIGH', cwe: 'CWE-79', summary: 'Unsafe raw HTML prop, dynamic code evaluation, unsafe raw SQL, or SQL template interpolation' },
  // MCP & Agent Config (4)
  { id: 'PG-MCP-001', category: 'mcp-config', severity: 'CRITICAL', cwe: 'CWE-798', summary: 'Hardcoded secrets inside committed MCP/agent JSON env blocks' },
  { id: 'PG-MCP-002', category: 'mcp-config', severity: 'MEDIUM', cwe: 'CWE-829', summary: 'Unpinned npx -y package in MCP config args' },
  { id: 'PG-MCP-003', category: 'mcp-config', severity: 'HIGH', cwe: 'CWE-250', summary: '--dangerously-skip-permissions or wildcard Bash(*) allow rule in shared agent config' },
  { id: 'PG-MCP-004', category: 'mcp-config', severity: 'HIGH', cwe: 'CWE-319', summary: 'Unencrypted non-loopback http:// remote MCP URL or hardcoded token in headers' },
];

export function runAllRules(files, rootFiles = {}, options = {}) {
  const categories = options.categories ? new Set(options.categories) : null;
  const results = [];
  if (!categories || categories.has('supabase-sql')) {
    results.push(...checkSupabaseSql(files));
  }
  if (!categories || categories.has('edge-functions')) {
    results.push(...checkEdgeFunctions(files));
  }
  if (!categories || categories.has('secrets')) {
    results.push(...checkSecrets(files, rootFiles));
  }
  if (!categories || categories.has('nextjs')) {
    results.push(...checkNextjs(files));
  }
  if (!categories || categories.has('mcp-config')) {
    results.push(...checkMcpConfig(files));
  }
  return results;
}

export { checkSupabaseSql, checkEdgeFunctions, checkSecrets, checkNextjs, checkMcpConfig };
