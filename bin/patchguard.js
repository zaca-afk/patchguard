#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { scanPaths, scanRepository } from '../src/scanner.js';
import { buildFixPlan, applyFixPlan, formatFixPlan } from '../src/fixer.js';
import { formatReport } from '../src/formatters.js';
import { RULE_CATALOG } from '../src/rules/index.js';
import { startMcpServer } from '../src/mcpServer.js';

const VERSION = '0.1.0';

function printHelp() {
  const lines = [
    `PatchGuard v${VERSION} — Zero-dependency security PR-guard for Supabase, Next.js & MCP`,
    '',
    'Usage:',
    '  patchguard scan [path...] [options]    Scan repository or paths across 21 rules',
    '  patchguard fix [path] [--write]        Preview (or emit) deterministic SQL/.gitignore fixes',
    '  patchguard mcp                         Start stdio JSON-RPC 2.0 MCP server',
    '  patchguard rules                       List all 21 security rules',
    '  patchguard --version                   Print version',
    '  patchguard --help                      Show this help',
    '',
    'Scan options:',
    '  --format <terminal|json|sarif|pr-comment|agent-prompt>  Output format (default: terminal)',
    '  --fail-on <critical|high|medium|none>                   Exit 1 threshold (default: critical)',
    '  --out <file>                                            Write formatted report to file',
    '  --no-color                                              Disable ANSI colors',
    '',
    'Examples:',
    '  patchguard scan .',
    '  patchguard scan . --format sarif --out patchguard.sarif',
    '  patchguard scan . --format pr-comment --fail-on high',
    '  patchguard fix . --write',
  ];
  process.stdout.write(lines.join('\n') + '\n');
}

function parseFlags(argv) {
  const positionals = [];
  const flags = {
    format: 'terminal',
    failOn: 'critical',
    out: null,
    noColor: false,
    write: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--format' && i + 1 < argv.length) {
      flags.format = argv[++i];
    } else if (arg.startsWith('--format=')) {
      flags.format = arg.slice('--format='.length);
    } else if (arg === '--fail-on' && i + 1 < argv.length) {
      flags.failOn = argv[++i];
    } else if (arg.startsWith('--fail-on=')) {
      flags.failOn = arg.slice('--fail-on='.length);
    } else if (arg === '--out' && i + 1 < argv.length) {
      flags.out = argv[++i];
    } else if (arg.startsWith('--out=')) {
      flags.out = arg.slice('--out='.length);
    } else if (arg === '--no-color') {
      flags.noColor = true;
    } else if (arg === '--write') {
      flags.write = true;
    } else if (!arg.startsWith('-')) {
      positionals.push(arg);
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }
  return { positionals, flags };
}

function shouldFail(summary, threshold) {
  const lvl = String(threshold || 'critical').toLowerCase();
  if (lvl === 'none') return false;
  if (lvl === 'medium') return summary.total > 0;
  if (lvl === 'high') return summary.critical > 0 || summary.high > 0;
  return summary.critical > 0;
}

function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    process.exit(0);
  }
  if (argv.includes('--version') || argv.includes('-v')) {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }

  const cmd = argv[0];
  const rest = argv.slice(1);

  if (cmd === 'rules') {
    for (const r of RULE_CATALOG) {
      process.stdout.write(`${r.id}  [${r.severity.padEnd(8)}]  ${r.cwe.padEnd(7)}  ${r.summary}\n`);
    }
    process.exit(0);
  }

  if (cmd === 'mcp') {
    startMcpServer();
    return;
  }

  if (cmd === 'fix') {
    const { positionals, flags } = parseFlags(rest);
    const target = positionals[0] || '.';
    const report = scanRepository(target);
    const plan = buildFixPlan(report, target);
    const applyResult = applyFixPlan(plan, { write: flags.write });
    process.stdout.write(formatFixPlan(plan, applyResult) + '\n');
    process.exit(0);
  }

  if (cmd === 'scan') {
    const { positionals, flags } = parseFlags(rest);
    const targets = positionals.length > 0 ? positionals : ['.'];
    const report = scanPaths(targets);
    const color = !flags.noColor && !flags.out && Boolean(process.stdout.isTTY);
    const output = formatReport(report, flags.format, { color });

    if (flags.out) {
      const outPath = path.resolve(flags.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, output + '\n', 'utf8');
      process.stdout.write(
        `PatchGuard wrote ${flags.format} report to ${outPath} (score ${report.summary.score}/100, verdict ${report.summary.verdict})\n`
      );
    } else {
      process.stdout.write(output + '\n');
    }

    process.exit(shouldFail(report.summary, flags.failOn) ? 1 : 0);
  }

  process.stderr.write(`Unknown command: ${cmd}. Run "patchguard --help" for usage.\n`);
  process.exit(2);
}

try {
  main();
} catch (err) {
  process.stderr.write(`PatchGuard error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(2);
}
