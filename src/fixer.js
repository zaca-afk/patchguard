import fs from 'node:fs';
import path from 'node:path';

function makeTimestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return [
    d.getUTCFullYear(),
    pad(d.getUTCMonth() + 1),
    pad(d.getUTCDate()),
    pad(d.getUTCHours()),
    pad(d.getUTCMinutes()),
    pad(d.getUTCSeconds()),
  ].join('');
}

export function buildFixPlan(report, targetDir = '.') {
  const absRoot = path.resolve(targetDir);
  const findings = report.findings || [];

  const sqlLines = [
    '-- PatchGuard deterministic security remediation migration',
    '-- Review every statement before applying to production.',
    '',
  ];
  let sqlChanges = 0;

  // PG-SQL-001: ENABLE ROW LEVEL SECURITY + commented owner-policy stub
  const missingRlsTables = new Set();
  for (const f of findings) {
    if (f.ruleId === 'PG-SQL-001' && f.meta && f.meta.table) {
      missingRlsTables.add(f.meta.table);
    }
  }
  for (const table of missingRlsTables) {
    sqlChanges++;
    const safeName = table.replace(/[^a-zA-Z0-9_."]/g, '');
    sqlLines.push(`ALTER TABLE ${safeName} ENABLE ROW LEVEL SECURITY;`);
    sqlLines.push(`-- Verify the ownership column name before uncommenting:`);
    sqlLines.push(`-- CREATE POLICY "owner_select" ON ${safeName} FOR SELECT TO authenticated USING ((select auth.uid()) = user_id);`);
    sqlLines.push(`-- CREATE POLICY "owner_write" ON ${safeName} FOR ALL TO authenticated USING ((select auth.uid()) = user_id) WITH CHECK ((select auth.uid()) = user_id);`);
    sqlLines.push('');
  }

  // PG-SQL-002: Commented replacement template for permissive policies
  for (const f of findings) {
    if (f.ruleId === 'PG-SQL-002' && f.meta && f.meta.table && f.meta.policyName) {
      sqlChanges++;
      sqlLines.push(`-- Tighten permissive policy "${f.meta.policyName}" on ${f.meta.table}:`);
      sqlLines.push(`-- DROP POLICY IF EXISTS "${f.meta.policyName}" ON ${f.meta.table};`);
      sqlLines.push(`-- CREATE POLICY "${f.meta.policyName}" ON ${f.meta.table} FOR ALL TO authenticated USING ((select auth.uid()) = user_id) WITH CHECK ((select auth.uid()) = user_id);`);
      sqlLines.push('');
    }
  }

  // PG-SQL-004: Pin search_path on SECURITY DEFINER functions (note: signature args may need review)
  const seenFns = new Set();
  for (const f of findings) {
    if (f.ruleId === 'PG-SQL-004' && f.meta && f.meta.fnName && !seenFns.has(f.meta.fnName)) {
      seenFns.add(f.meta.fnName);
      sqlChanges++;
      sqlLines.push(`-- Pin search_path (add parameter types if function is overloaded):`);
      sqlLines.push(`-- ALTER FUNCTION ${f.meta.fnName}() SET search_path = public, pg_temp;`);
      sqlLines.push('');
    }
  }

  // PG-SQL-007: Switch views to security_invoker = true
  const seenViews = new Set();
  for (const f of findings) {
    if (f.ruleId === 'PG-SQL-007' && f.meta && f.meta.viewName && !seenViews.has(f.meta.viewName)) {
      seenViews.add(f.meta.viewName);
      sqlChanges++;
      sqlLines.push(`ALTER VIEW ${f.meta.viewName} SET (security_invoker = true);`);
      sqlLines.push('');
    }
  }

  const sqlMigration =
    sqlChanges > 0
      ? {
          relativePath: `supabase/migrations/${makeTimestamp()}_patchguard_rls_fix.sql`,
          absPath: path.join(absRoot, 'supabase', 'migrations', `${makeTimestamp()}_patchguard_rls_fix.sql`),
          content: sqlLines.join('\n'),
          changes: sqlChanges,
        }
      : null;

  // .gitignore remediation for PG-SEC-004
  const needsGitignore = findings.some(
    (f) => f.ruleId === 'PG-SEC-004' && (f.file === '.gitignore' || /gitignore/i.test(f.title))
  );
  let gitignorePatch = null;
  if (needsGitignore) {
    const giPath = path.join(absRoot, '.gitignore');
    const existing = fs.existsSync(giPath) ? fs.readFileSync(giPath, 'utf8') : '';
    const additions = [];
    const existingLines = new Set(existing.split(/\r?\n/).map((l) => l.trim()));
    for (const entry of ['.env', '.env*.local']) {
      if (!existingLines.has(entry)) additions.push(entry);
    }
    if (additions.length > 0) {
      const prefix = existing.length > 0 && !existing.endsWith('\n') ? '\n' : '';
      const nextContent =
        existing +
        prefix +
        '\n# Added by PatchGuard\n' +
        additions.join('\n') +
        '\n';
      gitignorePatch = {
        relativePath: '.gitignore',
        absPath: giPath,
        additions,
        content: nextContent,
      };
    }
  }

  // Non-destructive preview diffs for PG-NEXT-001 (getSession -> getUser)
  const previewDiffs = findings
    .filter((f) => f.ruleId === 'PG-NEXT-001')
    .map((f) => {
      const before = f.evidence || 'supabase.auth.getSession()';
      const after = before.replace(/\.auth\.getSession\s*\(\s*\)/g, '.auth.getUser()');
      return {
        ruleId: f.ruleId,
        file: f.file,
        line: f.line,
        before,
        after,
        note: 'Review destructuring: getUser() returns { data: { user }, error } rather than { data: { session } }.',
      };
    });

  return {
    targetDir: absRoot,
    sqlMigration,
    gitignorePatch,
    previewDiffs,
    totalActions:
      (sqlMigration ? 1 : 0) + (gitignorePatch ? 1 : 0) + previewDiffs.length,
  };
}

export function applyFixPlan(plan, { write = false } = {}) {
  const written = [];
  if (!write) {
    return { mode: 'dry-run', written };
  }

  if (plan.sqlMigration) {
    fs.mkdirSync(path.dirname(plan.sqlMigration.absPath), { recursive: true });
    fs.writeFileSync(plan.sqlMigration.absPath, plan.sqlMigration.content, 'utf8');
    written.push(plan.sqlMigration.relativePath);
  }

  if (plan.gitignorePatch) {
    fs.writeFileSync(plan.gitignorePatch.absPath, plan.gitignorePatch.content, 'utf8');
    written.push(plan.gitignorePatch.relativePath);
  }

  return { mode: 'write', written };
}

export function formatFixPlan(plan, applyResult) {
  const lines = [];
  const modeLabel = applyResult.mode === 'write' ? 'APPLIED' : 'DRY-RUN (pass --write to emit files)';
  lines.push(`PatchGuard Fix Plan [${modeLabel}]`);
  lines.push(`Target: ${plan.targetDir}`);
  lines.push('');

  if (plan.totalActions === 0) {
    lines.push('No deterministic auto-fixes needed.');
    return lines.join('\n');
  }

  if (plan.sqlMigration) {
    lines.push(`1. SQL Migration -> ${plan.sqlMigration.relativePath} (${plan.sqlMigration.changes} item(s))`);
    lines.push('---');
    lines.push(plan.sqlMigration.content.trimEnd());
    lines.push('---');
    lines.push('');
  }

  if (plan.gitignorePatch) {
    lines.push(`2. .gitignore Update -> add: ${plan.gitignorePatch.additions.join(', ')}`);
    lines.push('');
  }

  if (plan.previewDiffs.length > 0) {
    lines.push(`3. Manual Review Preview Diffs (${plan.previewDiffs.length}):`);
    for (const d of plan.previewDiffs) {
      lines.push(`  ${d.file}:${d.line} [${d.ruleId}]`);
      lines.push(`  - ${d.before}`);
      lines.push(`  + ${d.after}`);
      lines.push(`    Note: ${d.note}`);
    }
    lines.push('');
  }

  if (applyResult.mode === 'write') {
    lines.push(`Written files: ${applyResult.written.length ? applyResult.written.join(', ') : 'none'}`);
  } else {
    lines.push('No files modified. Re-run with --write to emit SQL migration and .gitignore updates.');
  }
  return lines.join('\n');
}
