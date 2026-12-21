import { RULE_CATALOG } from './rules/index.js';

function ansi(code, text, enabled) {
  return enabled ? `\x1b[${code}m${text}\x1b[0m` : text;
}

function sevColor(sev, enabled) {
  if (sev === 'CRITICAL') return ansi('31;1', sev, enabled);
  if (sev === 'HIGH') return ansi('33;1', sev, enabled);
  return ansi('36', sev, enabled);
}

function verdictBadge(verdict, enabled) {
  if (verdict === 'BLOCK') return ansi('41;37;1', ' BLOCK ', enabled);
  if (verdict === 'FIX_FIRST') return ansi('43;30;1', ' FIX_FIRST ', enabled);
  return ansi('42;30;1', ' READY ', enabled);
}

export function formatTerminal(report, options = {}) {
  const color = Boolean(options.color);
  const { summary, findings } = report;
  const lines = [];

  lines.push(
    `${ansi('1', 'PatchGuard', color)} v${report.version}  ` +
      `Score: ${ansi('1', `${summary.score}/100`, color)}  ` +
      `${verdictBadge(summary.verdict, color)}`
  );
  const suppressedNote =
    summary.suppressedByBaseline > 0 ? `  Suppressed (baseline): ${summary.suppressedByBaseline}` : '';
  lines.push(
    `Scanned ${summary.filesScanned} file(s) in ${report.durationMs}ms | ` +
      `Critical: ${summary.critical}  High: ${summary.high}  Medium: ${summary.medium}  Total: ${summary.total}${suppressedNote}`
  );
  lines.push('');

  if (findings.length === 0) {
    lines.push(ansi('32', `No security issues found across ${summary.ruleCount} PatchGuard rules.`, color));
    return lines.join('\n');
  }

  for (const f of findings) {
    lines.push(
      `${sevColor(f.severity.padEnd(8), color)} ${ansi('1', f.ruleId, color)} (${f.cwe})  ${f.file}:${f.line}`
    );
    lines.push(`         ${f.title}`);
    if (f.evidence) {
      lines.push(`         Evidence: ${f.evidence}`);
    }
    lines.push(`         Fix: ${f.remediation}`);
    lines.push('');
  }

  lines.push(`Next step: run "patchguard fix <path>" to preview deterministic SQL/.gitignore fixes.`);
  return lines.join('\n');
}

export function formatJson(report) {
  return JSON.stringify(report, null, 2);
}

function sarifLevel(sev) {
  if (sev === 'CRITICAL' || sev === 'HIGH') return 'error';
  if (sev === 'MEDIUM') return 'warning';
  return 'note';
}

export function formatSarif(report) {
  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'PatchGuard',
            version: report.version,
            informationUri: 'https://github.com/zaca-afk/patchguard',
            rules: RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.id,
              shortDescription: { text: r.summary },
              properties: {
                tags: ['security', r.category, r.cwe],
                severity: r.severity,
              },
              defaultConfiguration: {
                level: sarifLevel(r.severity),
              },
            })),
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: {
            text: `${f.title}. ${f.message} Remediation: ${f.remediation}`,
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: {
                  uri: f.file,
                },
                region: {
                  startLine: Math.max(1, f.line || 1),
                },
              },
            },
          ],
          properties: {
            cwe: f.cwe,
            severity: f.severity,
            evidence: f.evidence,
          },
        })),
      },
    ],
  };
  return JSON.stringify(sarif, null, 2);
}

export function formatPrComment(report) {
  const { summary, findings } = report;
  const emoji = summary.verdict === 'BLOCK' ? 'BLOCKED' : summary.verdict === 'FIX_FIRST' ? 'FIX FIRST' : 'READY';
  const lines = [
    `## PatchGuard Security Check — \`${emoji}\` (${summary.score}/100)`,
    '',
    `| Metric | Value |`,
    `| --- | --- |`,
    `| Files scanned | ${summary.filesScanned} |`,
    `| Critical | ${summary.critical} |`,
    `| High | ${summary.high} |`,
    `| Medium | ${summary.medium} |`,
    ...(summary.suppressedByBaseline > 0
      ? [`| Suppressed (baseline) | ${summary.suppressedByBaseline} |`]
      : []),
    `| Duration | ${report.durationMs}ms |`,
    '',
  ];

  if (findings.length === 0) {
    lines.push(`All ${summary.ruleCount} Supabase RLS, Edge Function, Next.js auth/webhook, secret, and MCP config checks passed.`);
    return lines.join('\n');
  }

  lines.push('| Severity | Rule | Location | Issue |');
  lines.push('| --- | --- | --- | --- |');
  for (const f of findings.slice(0, 50)) {
    const safeTitle = f.title.replace(/\|/g, '\\|');
    lines.push(`| **${f.severity}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${safeTitle} |`);
  }
  if (findings.length > 50) {
    lines.push(`| ... | ... | ... | ${findings.length - 50} additional finding(s) truncated |`);
  }
  lines.push('');
  lines.push('<details><summary>Remediation steps</summary>');
  lines.push('');
  for (const f of findings.slice(0, 25)) {
    lines.push(`- **\`${f.ruleId}\`** (\`${f.file}:${f.line}\`): ${f.remediation}`);
  }
  lines.push('');
  lines.push('</details>');
  lines.push('');
  lines.push(`_Generated locally by PatchGuard CLI v${report.version} (zero telemetry)._`);
  return lines.join('\n');
}

export function formatAgentPrompt(report) {
  const { summary, findings } = report;
  if (findings.length === 0) {
    return 'PatchGuard scan returned 0 findings (score 100/100, verdict READY). No security fixes required.';
  }

  const lines = [
    `Fix the following ${summary.total} security findings reported by PatchGuard (score ${summary.score}/100, verdict ${summary.verdict}).`,
    `Make minimal, exact fixes. Do not introduce hardcoded secrets or disable security checks.`,
    '',
  ];
  findings.forEach((f, idx) => {
    lines.push(`${idx + 1}. [${f.severity}] ${f.ruleId} (${f.cwe}) — ${f.file}:${f.line}`);
    lines.push(`   Problem: ${f.message}`);
    lines.push(`   Required fix: ${f.remediation}`);
  });
  lines.push('');
  lines.push('After fixing, re-run: npx github:zaca-afk/patchguard scan .');
  return lines.join('\n');
}

export function formatReport(report, format = 'terminal', options = {}) {
  switch (String(format).toLowerCase()) {
    case 'json':
      return formatJson(report);
    case 'sarif':
      return formatSarif(report);
    case 'pr-comment':
    case 'markdown':
    case 'md':
      return formatPrComment(report);
    case 'agent-prompt':
    case 'prompt':
      return formatAgentPrompt(report);
    case 'terminal':
    default:
      return formatTerminal(report, options);
  }
}
