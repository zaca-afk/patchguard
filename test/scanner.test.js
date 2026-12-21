import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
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
    path.join(ROOT, 'README.md'),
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
  assert.match(terminal, /PatchGuard v0\.2\.0/);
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
  assert.match(agentPrompt, /npx github:zaca-afk\/patchguard scan \./);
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

test('MCP stdio server v0.2.0 exposes 5 tools including check_edge_functions over JSON-RPC 2.0', async () => {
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
      clientInfo: { name: 'test-client', version: '0.2.0' },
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
  assert.equal(initRes.result.serverInfo.version, '0.2.0');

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
