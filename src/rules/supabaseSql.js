// Cross-migration SQL security checks for Supabase / PostgreSQL (PG-SQL-001..009).

const SKIP_SCHEMAS = new Set([
  'auth',
  'storage',
  'extensions',
  'vault',
  'pg_catalog',
  'information_schema',
  'realtime',
  'graphql',
  'graphql_public',
  'supabase_functions',
  'supabase_migrations',
  'net',
  'cron',
  'pgsodium',
]);

function lineOfIndex(text, idx) {
  let line = 1;
  for (let i = 0; i < idx && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

// Replace SQL comments with spaces while keeping newlines intact for accurate line numbers.
function stripSqlComments(sql) {
  let out = '';
  let i = 0;
  const len = sql.length;
  while (i < len) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (ch === "'") {
      out += ch;
      i++;
      while (i < len) {
        out += sql[i];
        if (sql[i] === "'" && sql[i + 1] === "'") {
          out += sql[i + 1];
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '-' && next === '-') {
      out += '  ';
      i += 2;
      while (i < len && sql[i] !== '\n') {
        out += ' ';
        i++;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < len && !(sql[i] === '*' && sql[i + 1] === '/')) {
        out += sql[i] === '\n' ? '\n' : ' ';
        i++;
      }
      if (i < len) {
        out += '  ';
        i += 2;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

// Split SQL into statements respecting single quotes and dollar-quoted blocks ($$ or $tag$).
function splitSqlStatements(sql) {
  const statements = [];
  let start = 0;
  let i = 0;
  const len = sql.length;
  let inSingle = false;
  let dollarTag = null;

  while (i < len) {
    const ch = sql[i];
    if (dollarTag !== null) {
      if (sql.startsWith(dollarTag, i)) {
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      i++;
      continue;
    }
    if (inSingle) {
      if (ch === "'" && sql[i + 1] === "'") {
        i += 2;
        continue;
      }
      if (ch === "'") {
        inSingle = false;
      }
      i++;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      i++;
      continue;
    }
    if (ch === '$') {
      const m = /^\$([A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i));
      if (m) {
        dollarTag = m[0];
        i += dollarTag.length;
        continue;
      }
    }
    if (ch === ';') {
      const text = sql.slice(start, i);
      if (text.trim().length > 0) {
        const leadingWs = text.length - text.trimStart().length;
        statements.push({
          text,
          startIndex: start + leadingWs,
        });
      }
      start = i + 1;
    }
    i++;
  }

  const tail = sql.slice(start);
  if (tail.trim().length > 0) {
    const leadingWs = tail.length - tail.trimStart().length;
    statements.push({
      text: tail,
      startIndex: start + leadingWs,
    });
  }
  return statements;
}

function normalizeTableRef(rawSchema, rawTable) {
  const schema = rawSchema ? rawSchema.replace(/"/g, '').toLowerCase() : 'public';
  const table = rawTable.replace(/"/g, '').toLowerCase();
  return { schema, table, fullName: `${schema}.${table}` };
}

function snippet(text, max = 140) {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  return oneLine.length > max ? oneLine.slice(0, max - 3) + '...' : oneLine;
}

export function checkSupabaseSql(files) {
  const sqlFiles = files.filter((f) => f.path.toLowerCase().endsWith('.sql'));
  const findings = [];

  const createdTables = [];
  const rlsEnabledTables = new Set();
  const dynamicSqlFunctions = [];
  const revokedFunctions = new Set();

  for (const file of sqlFiles) {
    const cleaned = stripSqlComments(file.content);
    const statements = splitSqlStatements(cleaned);

    for (const stmt of statements) {
      const text = stmt.text;
      const line = lineOfIndex(cleaned, stmt.startIndex);

      // Collect CREATE TABLE definitions
      const createTableRe =
        /^\s*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(?:"?([A-Za-z_][A-Za-z0-9_]*)"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_]*)"?/i;
      const ct = createTableRe.exec(text);
      if (ct) {
        const ref = normalizeTableRef(ct[1], ct[2]);
        if (!SKIP_SCHEMAS.has(ref.schema)) {
          createdTables.push({
            schema: ref.schema,
            table: ref.table,
            fullName: ref.fullName,
            file: file.path,
            line,
            snippet: snippet(text),
          });
        }
        continue;
      }

      // Collect ALTER TABLE ... ENABLE ROW LEVEL SECURITY across all migrations
      const enableRlsRe =
        /\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:(?:"?([A-Za-z_][A-Za-z0-9_]*)"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_]*)"?\s+enable\s+row\s+level\s+security\b/i;
      const er = enableRlsRe.exec(text);
      if (er) {
        const ref = normalizeTableRef(er[1], er[2]);
        rlsEnabledTables.add(ref.fullName);
        continue;
      }

      // Collect REVOKE ALL/EXECUTE ON FUNCTION ... FROM PUBLIC / anon (for PG-SQL-009)
      const revokeFnRe =
        /^\s*revoke\s+(?:all(?:\s+privileges)?|execute)\s+on\s+function\s+(?:(?:"?([A-Za-z_][A-Za-z0-9_]*)"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_]*)"?\s*\([^)]*\)\s+from\s+([\s\S]+)$/i;
      const revMatch = revokeFnRe.exec(text);
      if (revMatch) {
        const ref = normalizeTableRef(revMatch[1], revMatch[2]);
        const targetRoles = revMatch[3].toLowerCase();
        if (/\bpublic\b/.test(targetRoles) || /\banon\b/.test(targetRoles)) {
          revokedFunctions.add(ref.fullName);
        }
        continue;
      }

      // PG-SQL-002, PG-SQL-003, PG-SQL-006 (storage.objects), PG-SQL-008 on CREATE POLICY
      const policyRe =
        /^\s*create\s+policy\s+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_]*))\s+on\s+(?:(?:"?([A-Za-z_][A-Za-z0-9_]*)"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_]*)"?/i;
      const pm = policyRe.exec(text);
      if (pm) {
        const policyName = pm[1] || pm[2];
        const target = normalizeTableRef(pm[3], pm[4]);
        const hasAuthUid = /\bauth\.uid\s*\(\s*\)/i.test(text);
        const isWriteOrAll = /\bfor\s+(insert|update|delete|all)\b/i.test(text);
        const hasForClause = /\bfor\s+(select|insert|update|delete|all)\b/i.test(text);
        const targetsAnonOrPublic = /\bto\s+(?:[A-Za-z0-9_,\s"]*\b)?(anon|public)\b/i.test(text);
        const targetsServiceRoleOnly = /\bto\s+service_role\b/i.test(text) && !targetsAnonOrPublic;
        const permissiveTrue =
          /\busing\s*\(\s*true\s*\)/i.test(text) || /\bwith\s+check\s*\(\s*true\s*\)/i.test(text);

        if (permissiveTrue && !hasAuthUid && !targetsServiceRoleOnly) {
          if (isWriteOrAll || !hasForClause || targetsAnonOrPublic) {
            findings.push({
              ruleId: 'PG-SQL-002',
              severity: 'CRITICAL',
              cwe: 'CWE-284',
              title: 'Permissive RLS policy allows unrestricted access',
              file: file.path,
              line,
              evidence: snippet(text),
              message: `Policy "${policyName}" on ${target.fullName} uses USING (true) / WITH CHECK (true) without auth.uid() scoping.`,
              remediation: `Restrict "${policyName}" to authenticated owners (e.g., USING ((select auth.uid()) = user_id) WITH CHECK ((select auth.uid()) = user_id)) or scope strictly to service_role.`,
              meta: { table: target.fullName, policyName },
            });
          }
        }

        if (/\b(raw_user_meta_data|user_metadata)\b/i.test(text)) {
          findings.push({
            ruleId: 'PG-SQL-003',
            severity: 'CRITICAL',
            cwe: 'CWE-269',
            title: 'Client-editable user_metadata referenced in RLS policy',
            file: file.path,
            line,
            evidence: snippet(text),
            message: `Policy "${policyName}" on ${target.fullName} trusts user_metadata / raw_user_meta_data, which users can modify via supabase.auth.updateUser().`,
            remediation: `Move roles and flags to app_metadata (raw_app_meta_data) or a server-managed table, then verify via (select auth.jwt()) -> 'app_metadata'.`,
            meta: { table: target.fullName, policyName },
          });
        }

        if (
          target.schema === 'storage' &&
          target.table === 'objects' &&
          (isWriteOrAll || !hasForClause) &&
          !hasAuthUid &&
          !targetsServiceRoleOnly
        ) {
          findings.push({
            ruleId: 'PG-SQL-006',
            severity: 'HIGH',
            cwe: 'CWE-732',
            title: 'Permissive storage.objects write policy without auth.uid()',
            file: file.path,
            line,
            evidence: snippet(text),
            message: `Storage policy "${policyName}" permits write/delete/all on storage.objects without checking auth.uid().`,
            remediation: `Scope uploads and deletes to the caller folder, e.g., (select auth.uid())::text = (storage.foldername(name))[1].`,
            meta: { table: 'storage.objects', policyName },
          });
        }

        // PG-SQL-008: Unwrapped auth.uid() / auth.jwt() inside RLS policy (per-row re-evaluation)
        const authCallRe = /\bauth\.(?:uid|jwt)\s*\(\s*\)/gi;
        let ac;
        let hasUnwrappedAuth = false;
        while ((ac = authCallRe.exec(text)) !== null) {
          const before = text.slice(Math.max(0, ac.index - 24), ac.index);
          if (!/\(\s*select\s+$/i.test(before)) {
            hasUnwrappedAuth = true;
            break;
          }
        }
        if (hasUnwrappedAuth && !targetsServiceRoleOnly) {
          findings.push({
            ruleId: 'PG-SQL-008',
            severity: 'MEDIUM',
            cwe: 'CWE-400',
            title: 'Unwrapped auth.uid()/auth.jwt() in RLS policy degrades performance',
            file: file.path,
            line,
            evidence: snippet(text),
            message: `Policy "${policyName}" on ${target.fullName} invokes auth.uid()/auth.jwt() per row instead of via a cached initPlan subquery.`,
            remediation: `Wrap calls in a scalar subquery: "(select auth.uid())" or "(select auth.jwt())".`,
            meta: { table: target.fullName, policyName },
          });
        }
        continue;
      }

      // PG-SQL-003 (outside CREATE POLICY): auth.jwt() reading user_metadata
      if (/\bauth\.jwt\s*\(\s*\)/i.test(text) && /\b(raw_user_meta_data|user_metadata)\b/i.test(text)) {
        findings.push({
          ruleId: 'PG-SQL-003',
          severity: 'CRITICAL',
          cwe: 'CWE-269',
          title: 'auth.jwt() authorization check reads user_metadata',
          file: file.path,
          line,
          evidence: snippet(text),
          message: `Statement references user_metadata / raw_user_meta_data via auth.jwt(), which is end-user writable.`,
          remediation: `Use raw_app_meta_data / app_metadata instead of user_metadata for any role or permission check.`,
        });
      }

      // PG-SQL-004 & PG-SQL-009: CREATE FUNCTION checks
      if (/^\s*create\s+(?:or\s+replace\s+)?function\b/i.test(text)) {
        const fnHeaderMatch =
          /create\s+(?:or\s+replace\s+)?function\s+(?:(?:"?([A-Za-z_][A-Za-z0-9_]*)"?)\s*\.\s*)?"?([A-Za-z_][A-Za-z0-9_]*)"?/i.exec(text);
        const fnRef = fnHeaderMatch
          ? normalizeTableRef(fnHeaderMatch[1], fnHeaderMatch[2])
          : { schema: 'public', table: 'function', fullName: 'public.function' };
        const fnName = fnHeaderMatch
          ? fnHeaderMatch[1]
            ? `${fnHeaderMatch[1]}.${fnHeaderMatch[2]}`
            : fnHeaderMatch[2]
          : 'function';

        if (/\bsecurity\s+definer\b/i.test(text) && !/\bset\s+search_path\b/i.test(text)) {
          findings.push({
            ruleId: 'PG-SQL-004',
            severity: 'HIGH',
            cwe: 'CWE-426',
            title: 'SECURITY DEFINER function missing SET search_path',
            file: file.path,
            line,
            evidence: snippet(text),
            message: `Function ${fnName} runs with SECURITY DEFINER without pinning search_path, allowing schema-shadowing hijacks.`,
            remediation: `Add "SET search_path = public, pg_temp" (or empty "") to the function definition.`,
            meta: { fnName },
          });
        }

        // PG-SQL-009: Dynamic SQL execution function (exec_sql or plpgsql EXECUTE)
        const isExecName = /^(?:exec|run|eval|raw|execute)_sql$/i.test(fnRef.table);
        const isPlpgsql = /\blanguage\s+plpgsql\b/i.test(text);
        const hasDynamicExecute =
          isPlpgsql && /\bexecute\s+(?:format\s*\(|[a-z_][a-z0-9_]*|'|\$)/i.test(text);
        if (!SKIP_SCHEMAS.has(fnRef.schema) && (isExecName || hasDynamicExecute)) {
          dynamicSqlFunctions.push({
            fullName: fnRef.fullName,
            fnName,
            file: file.path,
            line,
            snippet: snippet(text),
          });
        }
      }

      // PG-SQL-005: Excessive GRANT ALL or write privileges to anon / public
      const grantRe =
        /^\s*grant\s+(all(?:\s+privileges)?|[^;]*\b(?:insert|update|delete|truncate)\b)\s+on\b[^;]*\bto\s+(?:[^;]*\b)?(anon|public)\b/i;
      const gm = grantRe.exec(text);
      if (gm) {
        findings.push({
          ruleId: 'PG-SQL-005',
          severity: 'HIGH',
          cwe: 'CWE-732',
          title: 'Write or ALL privileges granted to anon/public',
          file: file.path,
          line,
          evidence: snippet(text),
          message: `GRANT ${gm[1].trim()} to "${gm[2]}" exposes database write surface to unauthenticated callers.`,
          remediation: `Revoke write privileges from anon/public and grant only the minimum privileges needed to authenticated or service_role.`,
        });
      }

      // PG-SQL-006 (part A): Public storage bucket insert
      if (/^\s*insert\s+into\s+(?:"?storage"?\s*\.\s*)?"?buckets"?\b/i.test(text)) {
        const isPublicTrue =
          /\bpublic\s*=\s*true\b/i.test(text) ||
          /,\s*true\s*\)/i.test(text) ||
          /values\s*\([^)]*,\s*true\b/i.test(text);
        if (isPublicTrue) {
          findings.push({
            ruleId: 'PG-SQL-006',
            severity: 'HIGH',
            cwe: 'CWE-732',
            title: 'Public Supabase storage bucket created in migration',
            file: file.path,
            line,
            evidence: snippet(text),
            message: `storage.buckets insert enables public = true, making every object readable by unauthenticated users.`,
            remediation: `Set public = false for sensitive buckets and serve files via signed URLs or explicit read-scoped policies.`,
          });
        }
      }

      // PG-SQL-007: CREATE VIEW without security_invoker = true
      const viewRe =
        /^\s*create\s+(?:or\s+replace\s+)?(?:temp(?:orary)?\s+)?view\s+([A-Za-z0-9_."]+)([\s\S]*?)\bas\b/i;
      const vm = viewRe.exec(text);
      if (vm) {
        const header = vm[2] || '';
        const hasInvoker = /\bsecurity_invoker\s*=\s*(?:true|on|1|'true')\b/i.test(header);
        if (!hasInvoker) {
          findings.push({
            ruleId: 'PG-SQL-007',
            severity: 'MEDIUM',
            cwe: 'CWE-863',
            title: 'View created without security_invoker = true',
            file: file.path,
            line,
            evidence: snippet(text),
            message: `View ${vm[1]} defaults to security definer semantics in PostgreSQL/Supabase, bypassing caller RLS policies.`,
            remediation: `Recreate the view with "WITH (security_invoker = true)" before AS.`,
            meta: { viewName: vm[1] },
          });
        }
      }
    }
  }

  // Cross-migration check for PG-SQL-001
  const reportedMissingRls = new Set();
  for (const tbl of createdTables) {
    if (!rlsEnabledTables.has(tbl.fullName) && !reportedMissingRls.has(tbl.fullName)) {
      reportedMissingRls.add(tbl.fullName);
      findings.push({
        ruleId: 'PG-SQL-001',
        severity: 'CRITICAL',
        cwe: 'CWE-862',
        title: 'Table created without Row Level Security enabled',
        file: tbl.file,
        line: tbl.line,
        evidence: tbl.snippet,
        message: `Table ${tbl.fullName} has no matching ALTER TABLE ${tbl.fullName} ENABLE ROW LEVEL SECURITY across scanned migrations.`,
        remediation: `Add "ALTER TABLE ${tbl.fullName} ENABLE ROW LEVEL SECURITY;" plus explicit owner-scoped policies in a new migration.`,
        meta: { table: tbl.fullName },
      });
    }
  }

  // Cross-migration check for PG-SQL-009 (dynamic SQL functions callable without REVOKE)
  const reportedDynFn = new Set();
  for (const fn of dynamicSqlFunctions) {
    if (!revokedFunctions.has(fn.fullName) && !reportedDynFn.has(fn.fullName)) {
      reportedDynFn.add(fn.fullName);
      findings.push({
        ruleId: 'PG-SQL-009',
        severity: 'CRITICAL',
        cwe: 'CWE-89',
        title: 'Dynamic SQL function exposed without REVOKE EXECUTE',
        file: fn.file,
        line: fn.line,
        evidence: fn.snippet,
        message: `Function ${fn.fnName} executes dynamic SQL (EXECUTE / exec_sql) with no matching REVOKE EXECUTE FROM PUBLIC / anon across migrations.`,
        remediation: `Remove dynamic SQL RPCs if unnecessary, or add "REVOKE ALL ON FUNCTION ${fn.fullName}(...) FROM PUBLIC, anon, authenticated;" and grant only to service_role.`,
        meta: { fnName: fn.fullName },
      });
    }
  }

  return findings;
}
