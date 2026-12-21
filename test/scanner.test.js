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
} from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const VULN_DIR = path.join(__dirname, 'fixtures', 'vulnerable-app');
const CLEAN_DIR = path.join(__dirname, 'fixtures', 'clean-app');
const BIN_PATH = path.join(ROOT, 'bin', 'patchguard.js');

test('vulnerable-app triggers all 21 rules with BLOCK verdict and score 0', () => {
  const report = scanRepository(VULN_DIR);
  const foundRules = new Set(report.findings.map((f) => f.ruleId));
  const expectedRules = RULE_CATALOG.map((r) => r.id);

  const missing = expectedRules.filter((id) => !foundRules.has(id));
  assert.deepEqual(missing, [], `Missing rules in vulnerable-app: ${missing.join(', ')}`);
  assert.equal(report.summary.ruleCount, 21);
  assert.equal(report.summary.verdict, 'BLOCK');
  assert.equal(report.summary.score, 0);
  assert.ok(report.summary.critical > 0);
});

test('clean-app scores 100/100 READY with zero findings (cross-migration RLS + anon JWT ignored)', () => {
  const report = scanRepository(CLEAN_DIR);
  assert.equal(
    report.summary.total,
    0,
    `Unexpected findings in clean-app: ${JSON.stringify(report.findings, null, 2)}`
  );
  assert.equal(report.summary.score, 100);
  assert.equal(report.summary.verdict, 'READY');
});

test('self-scan of src and bin returns 0 findings and score 100/100', () => {
  const report = scanPaths([path.join(ROOT, 'src'), path.join(ROOT, 'bin')], {
    baseRoot: ROOT,
  });
  assert.equal(
    report.summary.total,
    0,
    `Unexpected self-scan findings: ${JSON.stringify(report.findings, null, 2)}`
  );
  assert.equal(report.summary.score, 100);
  assert.equal(report.summary.verdict, 'READY');
});

test('all 5 output formatters produce valid outputs including SARIF v2.1.0', () => {
  const report = scanRepository(VULN_DIR);

  const terminal = formatReport(report, 'terminal', { color: false });
  assert.match(terminal, /PatchGuard v0\.1\.0/);
  assert.match(terminal, /BLOCK/);

  const jsonOut = JSON.parse(formatReport(report, 'json'));
  assert.equal(jsonOut.summary.verdict, 'BLOCK');
  assert.ok(jsonOut.findings.length >= 21);

  const sarif = JSON.parse(formatReport(report, 'sarif'));
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 21);
  assert.ok(sarif.runs[0].results.length >= 21);

  const prComment = formatReport(report, 'pr-comment');
  assert.match(prComment, /## PatchGuard Security Check/);
  assert.match(prComment, /PG-SQL-001/);

  const agentPrompt = formatReport(report, 'agent-prompt');
  assert.match(agentPrompt, /Fix the following/);
  assert.match(agentPrompt, /npx github:zaca-afk\/patchguard scan \./);
});

test('buildFixPlan produces SQL migration, .gitignore patch, and getUser preview diff', () => {
  const report = scanRepository(VULN_DIR);
  const plan = buildFixPlan(report, VULN_DIR);

  assert.ok(plan.sqlMigration, 'Expected SQL migration plan');
  assert.match(plan.sqlMigration.content, /ALTER TABLE public\.orders ENABLE ROW LEVEL SECURITY;/);
  assert.match(plan.sqlMigration.content, /ALTER VIEW public\.order_summary SET \(security_invoker = true\);/);
  assert.ok(plan.gitignorePatch, 'Expected .gitignore patch');
  assert.ok(plan.gitignorePatch.additions.includes('.env'));
  assert.ok(plan.previewDiffs.length >= 1, 'Expected getSession->getUser preview diff');
  assert.match(plan.previewDiffs[0].after, /getUser\(\)/);
});

test('MCP stdio server handles initialize, tools/list, and tools/call over JSON-RPC 2.0', async () => {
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
      clientInfo: { name: 'test-client', version: '0.1.0' },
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
    params: { name: 'generate_rls_fix_sql', arguments: { path: VULN_DIR } },
  });

  await new Promise((resolve) => {
    const timer = setInterval(() => {
      if (responses.length >= 4) {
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
  assert.equal(responses.length, 4, `Expected 4 JSON-RPC responses, got ${responses.length}`);

  const initRes = responses.find((r) => r.id === 1);
  assert.equal(initRes.result.protocolVersion, '2024-11-05');
  assert.equal(initRes.result.serverInfo.name, 'patchguard');

  const listRes = responses.find((r) => r.id === 2);
  const toolNames = listRes.result.tools.map((t) => t.name).sort();
  assert.deepEqual(toolNames, [
    'check_secrets_and_mcp',
    'check_supabase_rls',
    'generate_rls_fix_sql',
    'scan_repository',
  ]);

  const cleanCall = responses.find((r) => r.id === 3);
  const parsedClean = JSON.parse(cleanCall.result.content[0].text);
  assert.equal(parsedClean.summary.score, 100);
  assert.equal(parsedClean.summary.verdict, 'READY');

  const fixCall = responses.find((r) => r.id === 4);
  assert.match(fixCall.result.content[0].text, /ALTER TABLE public\.orders ENABLE ROW LEVEL SECURITY;/);
});
