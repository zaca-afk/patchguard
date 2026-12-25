import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  VERSION,
  scanRepository,
  scanPaths,
  buildFixPlan,
  formatReport,
  RULE_CATALOG,
  createBaselineObject,
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable-app');
const CLEAN_DIR = path.join(__dirname, 'fixtures', 'clean-app');
const BIN_PATH = path.join(ROOT, 'bin', 'patchguard.js');

test('vulnerable-app triggers all 25 rules with BLOCK verdict and score 0', () => {
  const report = scanRepository(VULN_DIR);
  const foundRules = new Set(report.findings.map((f) => f.ruleId));
  const expectedRules = RULE_CATALOG.map((r) => r.id);

  const missing = expectedRules.filter((id) => !foundRules.has(id));
  assert.deepEqual(missing, [], `Missing rules in vulnerable-app: ${missing.join(', ')}`);
  assert.equal(report.summary.ruleCount, 25);
  assert.equal(report.summary.verdict, 'BLOCK');
  assert.equal(report.summary.score, 0);
  assert.ok(report.summary.critical > 0);
});

test('clean-app scores 100/100 READY with zero findings (cross-migration RLS, initPlan, Edge auth, anon JWT)', () => {
  const report = scanRepository(CLEAN_DIR);
  assert.equal(
    report.summary.total,
    0,
    `Unexpected findings in clean-app: ${JSON.stringify(report.findings, null, 2)}`
  );
  assert.equal(report.summary.score, 100);
  assert.equal(report.summary.verdict, 'READY');
});

test('self-scan of src, bin, docs, and MCP manifests returns 0 findings and score 100/100', () => {
  const targets = [
    path.join(ROOT, 'src'),
    path.join(ROOT, 'bin'),
    path.join(ROOT, 'action.yml'),
    path.join(ROOT, 'SECURITY.md'),
    path.join(ROOT, 'CHANGELOG.md'),
    path.join(ROOT, 'README.md'),
    path.join(ROOT, 'README.ru.md'),
    path.join(ROOT, 'site', 'index.html'),
    path.join(ROOT, 'glama.json'),
    path.join(ROOT, 'smithery.yaml'),
    path.join(ROOT, 'server.json'),
  ];
  const report = scanPaths(targets, { baseRoot: ROOT });
  assert.equal(
    report.summary.total,
    0,
    `Unexpected self-scan findings: ${JSON.stringify(report.findings, null, 2)}`
  );
  assert.equal(report.summary.score, 100);
  assert.equal(report.summary.verdict, 'READY');
});

test('baseline suppresses accepted legacy findings while surfacing newly added ones', () => {
  const initial = scanRepository(VULN_DIR);
  const baseline = createBaselineObject(initial);
  const rescan = scanRepository(VULN_DIR, { baseline });

  assert.equal(rescan.summary.total, 0);
  assert.equal(rescan.summary.suppressedByBaseline, initial.findings.length);
  assert.equal(rescan.summary.score, 100);
  assert.equal(rescan.summary.verdict, 'READY');

  // Drop one entry from baseline to simulate a new regression
  baseline.entries.pop();
  const regressed = scanRepository(VULN_DIR, { baseline });
  assert.equal(regressed.summary.total, 1);
});

test('all 5 output formatters produce valid outputs including SARIF v2.1.0 with 25 rules', () => {
  const report = scanRepository(VULN_DIR);

  const terminal = formatReport(report, 'terminal', { color: false });
  assert.match(terminal, new RegExp(`PatchGuard v${VERSION.replace(/\./g, '\\.')}`));
  assert.match(terminal, /BLOCK/);

  const jsonOut = JSON.parse(formatReport(report, 'json'));
  assert.equal(jsonOut.summary.verdict, 'BLOCK');
  assert.ok(jsonOut.findings.length >= 25);

  const sarif = JSON.parse(formatReport(report, 'sarif'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 25);
  assert.ok(sarif.runs[0].results.length >= 25);

  const prComment = formatReport(report, 'pr-comment');
  assert.match(prComment, /## PatchGuard Security Check/);
  assert.match(prComment, /PG-EDGE-001/);

  const agentPrompt = formatReport(report, 'agent-prompt');
  assert.match(agentPrompt, /Fix the following/);
  assert.match(agentPrompt, /npx patchguard scan \./);
});

test('buildFixPlan emits (select auth.uid()) SQL migration, .gitignore patch, and getUser preview diff', () => {
  const report = scanRepository(VULN_DIR);
  const plan = buildFixPlan(report, VULN_DIR);

  assert.ok(plan.sqlMigration, 'Expected SQL migration plan');
  assert.match(plan.sqlMigration.content, /ALTER TABLE public\.orders ENABLE ROW LEVEL SECURITY;/);
  assert.match(plan.sqlMigration.content, /\(select auth\.uid\(\)\) = user_id/);
  assert.match(plan.sqlMigration.content, /ALTER VIEW public\.order_summary SET \(security_invoker = true\);/);
  assert.ok(plan.gitignorePatch, 'Expected .gitignore patch');
  assert.ok(plan.gitignorePatch.additions.includes('.env'));
  assert.ok(plan.previewDiffs.length >= 1, 'Expected getSession->getUser preview diff');
  assert.match(plan.previewDiffs[0].after, /getUser\(\)/);
});

test('MCP stdio server exposes 5 tools including check_edge_functions over JSON-RPC 2.0', async () => {
  const child = spawn(process.execPath, [BIN_PATH, 'mcp'], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const responses = [];
  let stderr = '';
  let buf = '';

  child.stdout.setEncoding('utf8');
  child.stderr.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) !== -1) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (line) responses.push(JSON.parse(line));
    }
  });
  child.stderr.on('data', (chunk) => {
    stderr += chunk;
  });

  const send = (obj) => child.stdin.write(JSON.stringify(obj) + '\n');

  send({
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'test-client', version: VERSION },
    },
  });
  send({ jsonrpc: '2.0', method: 'notifications/initialized' });
  send({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  send({
    jsonrpc: '2.0',
    id: 3,
    method: 'tools/call',
    params: { name: 'scan_repository', arguments: { path: CLEAN_DIR } },
  });
  send({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'check_edge_functions', arguments: { path: VULN_DIR } },
  });
  send({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: { name: 'generate_rls_fix_sql', arguments: { path: VULN_DIR } },
  });

  await new Promise((resolve) => {
    const timer = setInterval(() => {
      if (responses.length >= 5) {
        clearInterval(timer);
        child.stdin.end();
        resolve();
      }
    }, 25);
    setTimeout(() => {
      clearInterval(timer);
      child.kill();
      resolve();
    }, 5000);
  });

  assert.equal(stderr, '', `Unexpected stderr from MCP server: ${stderr}`);
  assert.equal(responses.length, 5, `Expected 5 JSON-RPC responses, got ${responses.length}`);

  const initRes = responses.find((r) => r.id === 1);
  assert.equal(initRes.result.protocolVersion, '2024-11-05');
  assert.equal(initRes.result.serverInfo.name, 'patchguard');
  assert.equal(initRes.result.serverInfo.version, VERSION);

  const listRes = responses.find((r) => r.id === 2);
  const toolNames = listRes.result.tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    'check_edge_functions',
    'check_secrets_and_mcp',
    'check_supabase_rls',
    'generate_rls_fix_sql',
    'scan_repository',
  ]);

  const cleanCall = responses.find((r) => r.id === 3);
  const parsedClean = JSON.parse(cleanCall.result.content[0].text);
  assert.equal(parsedClean.summary.score, 100);
  assert.equal(parsedClean.summary.verdict, 'READY');

  const edgeCall = responses.find((r) => r.id === 4);
  const parsedEdge = JSON.parse(edgeCall.result.content[0].text);
  assert.ok(parsedEdge.findings.some((f) => f.ruleId === 'PG-EDGE-001'));

  const fixCall = responses.find((r) => r.id === 5);
  assert.match(fixCall.result.content[0].text, /ALTER TABLE public\.orders ENABLE ROW LEVEL SECURITY;/);
});

test('version consistency and verbatim SPDX MIT license', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const serverJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'server.json'), 'utf8'));
  const smithery = fs.readFileSync(path.join(ROOT, 'smithery.yaml'), 'utf8');
  const license = fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8');

  assert.equal(pkg.version, VERSION);
  assert.equal(pkg.mcpName, 'io.github.zaca-afk/patchguard');
  assert.equal(serverJson.version, VERSION);
  assert.ok(serverJson.description.length <= 100, `server.json description too long: ${serverJson.description.length}`);
  assert.equal(serverJson.packages[0].identifier, 'patchguard');
  assert.equal(serverJson.packages[0].version, VERSION);
  assert.match(smithery, new RegExp(`patchguard@${VERSION.replace(/\./g, '\\.')}`));
  assert.match(license, /AUTHORS OR COPYRIGHT HOLDERS BE LIABLE/);
  assert.doesNotMatch(license, /IN NO EVENT SHALL THE SOFTWARE BE LIABLE/);
});

test('action-entrypoint.mjs writes GITHUB_OUTPUT, SARIF, and GITHUB_STEP_SUMMARY', () => {
  const entrypoint = path.join(ROOT, 'bin', 'action-entrypoint.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patchguard-action-test-'));

  try {
    const cleanOut = path.join(tmpDir, 'clean.out');
    const cleanSum = path.join(tmpDir, 'clean.summary.md');
    const cleanSarif = path.join(tmpDir, 'clean.sarif');
    const cleanRes = spawnSync(process.execPath, [entrypoint], {
      env: {
        ...process.env,
        RUNNER_TEMP: tmpDir,
        GITHUB_OUTPUT: cleanOut,
        GITHUB_STEP_SUMMARY: cleanSum,
        INPUT_PATH: CLEAN_DIR,
        INPUT_FORMAT: 'pr-comment',
        INPUT_FAIL_ON: 'medium',
        INPUT_SARIF_FILE: cleanSarif,
        INPUT_BASELINE: '',
        INPUT_SINCE: '',
        INPUT_WRITE_SUMMARY: 'true',
      },
      encoding: 'utf8',
    });

    assert.equal(cleanRes.status, 0, cleanRes.stderr);
    const cleanOutputTxt = fs.readFileSync(cleanOut, 'utf8');
    assert.match(cleanOutputTxt, /^score=100$/m);
    assert.match(cleanOutputTxt, /^verdict=READY$/m);
    assert.match(cleanOutputTxt, /^critical_count=0$/m);
    assert.match(fs.readFileSync(cleanSum, 'utf8'), /READY/);
    const cleanSarifObj = JSON.parse(fs.readFileSync(cleanSarif, 'utf8'));
    assert.equal(cleanSarifObj.version, '2.1.0');
    assert.equal(cleanSarifObj.runs[0].results.length, 0);

    const vulnOut = path.join(tmpDir, 'vuln.out');
    const vulnSum = path.join(tmpDir, 'vuln.summary.md');
    const vulnSarif = path.join(tmpDir, 'vuln.sarif');
    const vulnRes = spawnSync(process.execPath, [entrypoint], {
      env: {
        ...process.env,
        RUNNER_TEMP: tmpDir,
        GITHUB_OUTPUT: vulnOut,
        GITHUB_STEP_SUMMARY: vulnSum,
        INPUT_PATH: VULN_DIR,
        INPUT_FORMAT: 'pr-comment',
        INPUT_FAIL_ON: 'critical',
        INPUT_SARIF_FILE: vulnSarif,
        INPUT_BASELINE: '',
        INPUT_SINCE: '',
        INPUT_WRITE_SUMMARY: 'true',
      },
      encoding: 'utf8',
    });

    assert.equal(vulnRes.status, 1, vulnRes.stderr);
    const vulnOutputTxt = fs.readFileSync(vulnOut, 'utf8');
    assert.match(vulnOutputTxt, /^score=0$/m);
    assert.match(vulnOutputTxt, /^verdict=BLOCK$/m);
    assert.match(vulnOutputTxt, /^critical_count=13$/m);
    assert.match(fs.readFileSync(vulnSum, 'utf8'), /BLOCKED/);
    const vulnSarifObj = JSON.parse(fs.readFileSync(vulnSarif, 'utf8'));
    assert.equal(vulnSarifObj.runs[0].tool.driver.rules.length, 25);
    assert.ok(vulnSarifObj.runs[0].results.length >= 25);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('MCP generate_rls_fix_sql reports unresolved manual SQL findings (PG-SQL-003) instead of false pass', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patchguard-mcp-manual-sql-'));
  const migDir = path.join(tmpDir, 'supabase', 'migrations');
  fs.mkdirSync(migDir, { recursive: true });
  fs.writeFileSync(
    path.join(migDir, '001_meta.sql'),
    [
      'CREATE TABLE public.notes (',
      '  id uuid PRIMARY KEY,',
      '  user_id uuid NOT NULL',
      ');',
      'ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;',
      'CREATE POLICY "notes_admin" ON public.notes',
      '  FOR DELETE TO authenticated',
      "  USING (((select auth.jwt()) -> 'user_metadata' ->> 'role') = 'admin');",
      '',
    ].join('\n'),
    'utf8'
  );

  try {
    const child = spawn(process.execPath, [BIN_PATH, 'mcp'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const responses = [];
    let stderr = '';
    let buf = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      buf += chunk;
      let idx;
      while ((idx = buf.indexOf('\n')) !== -1) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (line) responses.push(JSON.parse(line));
      }
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });

    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'test-client', version: VERSION },
        },
      }) + '\n'
    );
    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'generate_rls_fix_sql', arguments: { path: tmpDir } },
      }) + '\n'
    );

    await new Promise((resolve) => {
      const timer = setInterval(() => {
        if (responses.length >= 2) {
          clearInterval(timer);
          child.stdin.end();
          resolve();
        }
      }, 25);
      setTimeout(() => {
        clearInterval(timer);
        child.kill();
        resolve();
      }, 5000);
    });

    assert.equal(stderr, '', `Unexpected stderr from MCP server: ${stderr}`);
    assert.equal(responses.length, 2, `Expected 2 JSON-RPC responses, got ${responses.length}`);
    const sqlText = responses.find((r) => r.id === 2).result.content[0].text;
    assert.match(sqlText, /PG-SQL-003/);
    assert.match(sqlText, /manual remediation/i);
    assert.doesNotMatch(sqlText, /all SQL checks passed/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
