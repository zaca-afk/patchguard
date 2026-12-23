// Zero-dependency stdio JSON-RPC 2.0 MCP server (protocolVersion: 2024-11-05).
import { scanRepository } from './scanner.js';
import { buildFixPlan } from './fixer.js';
import { VERSION } from './version.js';

const PROTOCOL_VERSION = '2024-11-05';

const MCP_TOOLS = [
  {
    name: 'scan_repository',
    description:
      'Run all 25 PatchGuard security rules across a Supabase/Edge Functions/Next.js/MCP repository and return score, verdict, and findings.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Repository directory path (defaults to current working directory).' },
        categories: {
          type: 'array',
          items: { type: 'string', enum: ['supabase-sql', 'edge-functions', 'secrets', 'nextjs', 'mcp-config'] },
          description: 'Optional subset of rule categories to execute.',
        },
      },
    },
  },
  {
    name: 'check_supabase_rls',
    description:
      'Run cross-migration Supabase/PostgreSQL SQL RLS, policy, initPlan performance, dynamic SQL, SECURITY DEFINER, GRANT, storage, and view checks.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Repository or migrations directory path.' },
      },
    },
  },
  {
    name: 'check_edge_functions',
    description:
      'Scan Supabase Edge Functions (supabase/functions/**) and supabase/config.toml for unauthenticated service_role / sb_secret usage.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Repository directory path.' },
      },
    },
  },
  {
    name: 'check_secrets_and_mcp',
    description:
      'Scan for hardcoded service_role JWTs, leaked NEXT_PUBLIC_/VITE_ secrets, provider API tokens, .env hygiene, and risky MCP/agent configs.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Repository directory path.' },
      },
    },
  },
  {
    name: 'generate_rls_fix_sql',
    description:
      'Analyze SQL RLS findings in a repository and return a deterministic SQL remediation migration (dry-run; does not write files).',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', description: 'Repository directory path.' },
      },
    },
  },
];

function sendMessage(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function sendResult(id, result) {
  sendMessage({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message) {
  sendMessage({ jsonrpc: '2.0', id, error: { code, message } });
}

function handleToolCall(name, args = {}) {
  const target = typeof args.path === 'string' && args.path.trim() ? args.path.trim() : '.';
  if (name === 'scan_repository') {
    const opts = Array.isArray(args.categories) ? { categories: args.categories } : {};
    const report = scanRepository(target, opts);
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      isError: false,
    };
  }
  if (name === 'check_supabase_rls') {
    const report = scanRepository(target, { categories: ['supabase-sql'] });
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      isError: false,
    };
  }
  if (name === 'check_edge_functions') {
    const report = scanRepository(target, { categories: ['edge-functions'] });
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      isError: false,
    };
  }
  if (name === 'check_secrets_and_mcp') {
    const report = scanRepository(target, { categories: ['secrets', 'mcp-config'] });
    return {
      content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
      isError: false,
    };
  }
  if (name === 'generate_rls_fix_sql') {
    const report = scanRepository(target, { categories: ['supabase-sql'] });
    const plan = buildFixPlan(report, target);
    const automatedRuleIds = new Set(['PG-SQL-001', 'PG-SQL-002', 'PG-SQL-004', 'PG-SQL-007']);
    const manualFindings = (report.findings || []).filter((f) => !automatedRuleIds.has(f.ruleId));

    const formatManualBlock = (header, items) => {
      const lines = [header];
      for (const f of items) {
        lines.push(
          `-- [${f.severity}] ${f.ruleId} (${f.file}:${f.line}): ${f.title} — Fix: ${f.remediation}`
        );
      }
      return lines.join('\n');
    };

    let sqlText;
    if (plan.sqlMigration) {
      sqlText = plan.sqlMigration.content;
      if (manualFindings.length > 0) {
        sqlText +=
          '\n\n' +
          formatManualBlock(
            `-- Manual SQL findings requiring review (${manualFindings.length} finding(s) without automated DDL):`,
            manualFindings
          );
      }
    } else if (report.findings && report.findings.length > 0) {
      sqlText = formatManualBlock(
        `-- PatchGuard found ${report.findings.length} SQL finding(s) that require manual remediation (no automated DDL migration generated):`,
        report.findings
      );
    } else {
      sqlText = '-- No deterministic SQL fixes required (all SQL checks passed).';
    }
    return {
      content: [{ type: 'text', text: sqlText }],
      isError: false,
    };
  }
  throw new Error(`Unknown tool: ${name}`);
}

function handleRequest(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;

  // Notifications have no id and expect no response.
  if (id === undefined || id === null) {
    return;
  }

  try {
    if (method === 'initialize') {
      sendResult(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: {
          tools: {},
        },
        serverInfo: {
          name: 'patchguard',
          version: VERSION,
        },
      });
      return;
    }

    if (method === 'ping') {
      sendResult(id, {});
      return;
    }

    if (method === 'tools/list') {
      sendResult(id, { tools: MCP_TOOLS });
      return;
    }

    if (method === 'tools/call') {
      const toolName = params && params.name;
      const toolArgs = (params && params.arguments) || {};
      const toolResult = handleToolCall(toolName, toolArgs);
      sendResult(id, toolResult);
      return;
    }

    sendError(id, -32601, `Method not found: ${method}`);
  } catch (err) {
    sendError(id, -32603, err instanceof Error ? err.message : String(err));
  }
}

export function startMcpServer() {
  let buffer = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    let newlineIdx;
    while ((newlineIdx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newlineIdx).trim();
      buffer = buffer.slice(newlineIdx + 1);
      if (!line) continue;
      let parsed;
      try {
        parsed = JSON.parse(line);
      } catch {
        sendError(null, -32700, 'Parse error');
        continue;
      }
      handleRequest(parsed);
    }
  });
  process.stdin.on('end', () => {
    process.exit(0);
  });
  process.stdin.resume();
}

export { MCP_TOOLS, PROTOCOL_VERSION };
