// Security checks for committed MCP and AI coding agent configuration JSON files.

const MCP_CONFIG_RE =
  /(?:^|\/)(?:\.mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.cursor\/mcp\.json|\.vscode\/mcp\.json|\.claude\/settings(?:\.local)?\.json)$/i;

const SECRET_KEY_NAME_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|PAT|CREDENTIAL)/i;
const PLACEHOLDER_RE =
  /(your[_-]|example|placeholder|changeme|replace[_-]?me|dummy|sample|000000|xxxxxx|<[^>]+>)/i;

function isEnvReference(val) {
  return /^\$\{[^}]+\}$/.test(val) || /^\$[A-Z0-9_]+$/.test(val);
}

function findLine(content, needle, fallback = 1) {
  if (!needle) return fallback;
  const idx = content.indexOf(needle);
  if (idx === -1) return fallback;
  return content.slice(0, idx).split('\n').length;
}

function redact(val) {
  if (val.length <= 10) return val.slice(0, 3) + '***';
  return `${val.slice(0, 6)}...${val.slice(-4)}`;
}

function isUnpinnedNpxPackage(pkg) {
  if (!pkg || pkg.startsWith('-')) return false;
  if (pkg.startsWith('@')) {
    // Scoped package: @scope/pkg@1.2.3 has a second '@'
    const secondAt = pkg.indexOf('@', 1);
    return secondAt === -1;
  }
  return !pkg.includes('@');
}

function inspectServerEntry(serverName, cfg, file, findings) {
  if (!cfg || typeof cfg !== 'object') return;

  // PG-MCP-001: Hardcoded secrets in env object
  if (cfg.env && typeof cfg.env === 'object') {
    for (const [envKey, rawVal] of Object.entries(cfg.env)) {
      if (typeof rawVal !== 'string') continue;
      const val = rawVal.trim();
      if (!val || isEnvReference(val) || PLACEHOLDER_RE.test(val)) continue;
      const isUrlCred = /URL$/i.test(envKey) && /:\/\/[^:@\s]+:[^@\s]+@/.test(val);
      if (SECRET_KEY_NAME_RE.test(envKey) || isUrlCred) {
        findings.push({
          ruleId: 'PG-MCP-001',
          severity: 'CRITICAL',
          cwe: 'CWE-798',
          title: 'Hardcoded secret in MCP server env config',
          file: file.path,
          line: findLine(file.content, `"${envKey}"`),
          evidence: `${serverName}.env.${envKey}=${redact(val)}`,
          message: `Committed MCP config hardcodes credential "${envKey}" for server "${serverName}".`,
          remediation: `Replace the literal with an environment interpolation (e.g., "\${${envKey}}") and rotate the exposed credential.`,
        });
      }
    }
  }

  // PG-MCP-002: Unpinned npx -y <package>
  const cmd = typeof cfg.command === 'string' ? cfg.command.trim() : '';
  const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
  if (/(?:^|[\\/])npx(?:\.cmd)?$/i.test(cmd)) {
    for (let i = 0; i < args.length; i++) {
      if (args[i] === '-y' || args[i] === '--yes') {
        const nextPkg = args[i + 1];
        if (nextPkg && isUnpinnedNpxPackage(nextPkg)) {
          findings.push({
            ruleId: 'PG-MCP-002',
            severity: 'MEDIUM',
            cwe: 'CWE-829',
            title: 'Unpinned npx -y package in MCP config',
            file: file.path,
            line: findLine(file.content, nextPkg),
            evidence: `npx ${args[i]} ${nextPkg}`,
            message: `MCP server "${serverName}" executes "${nextPkg}" via npx without pinning a version.`,
            remediation: `Pin an explicit immutable version (e.g., "${nextPkg}@1.0.0") to prevent supply-chain drift.`,
          });
        }
      }
    }
  }

  // PG-MCP-003: --dangerously-skip-permissions in args
  if (args.some((a) => a.includes('--dangerously-skip-permissions'))) {
    findings.push({
      ruleId: 'PG-MCP-003',
      severity: 'HIGH',
      cwe: 'CWE-250',
      title: 'Agent config disables permission prompts',
      file: file.path,
      line: findLine(file.content, '--dangerously-skip-permissions'),
      evidence: `${serverName}: --dangerously-skip-permissions`,
      message: `Shared config passes --dangerously-skip-permissions, allowing unreviewed shell/file actions.`,
      remediation: `Remove --dangerously-skip-permissions from committed configs and require explicit scoped tool allowlists.`,
    });
  }
}

export function checkMcpConfig(files) {
  const findings = [];

  for (const file of files) {
    if (!MCP_CONFIG_RE.test(file.path)) continue;
    let parsed;
    try {
      parsed = JSON.parse(file.content);
    } catch {
      continue;
    }
    if (!parsed || typeof parsed !== 'object') continue;

    // Inspect mcpServers / servers maps
    const serverMaps = [];
    if (parsed.mcpServers && typeof parsed.mcpServers === 'object') {
      serverMaps.push(parsed.mcpServers);
    }
    if (parsed.servers && typeof parsed.servers === 'object') {
      serverMaps.push(parsed.servers);
    }
    for (const map of serverMaps) {
      for (const [name, cfg] of Object.entries(map)) {
        inspectServerEntry(name, cfg, file, findings);
      }
    }

    // PG-MCP-003: Top-level --dangerously-skip-permissions or overly broad permissions.allow
    if (file.content.includes('--dangerously-skip-permissions')) {
      const already = findings.some(
        (f) => f.ruleId === 'PG-MCP-003' && f.file === file.path && f.evidence.includes('--dangerously-skip-permissions')
      );
      if (!already) {
        findings.push({
          ruleId: 'PG-MCP-003',
          severity: 'HIGH',
          cwe: 'CWE-250',
          title: 'Agent config disables permission prompts',
          file: file.path,
          line: findLine(file.content, '--dangerously-skip-permissions'),
          evidence: '--dangerously-skip-permissions',
          message: `Shared project agent config enables --dangerously-skip-permissions.`,
          remediation: `Remove --dangerously-skip-permissions from committed project settings.`,
        });
      }
    }

    const allowList = parsed.permissions && Array.isArray(parsed.permissions.allow)
      ? parsed.permissions.allow.map(String)
      : [];
    const broadAllow = allowList.find(
      (entry) => /^Bash\(\s*\*\s*\)$/i.test(entry.trim()) || entry.trim() === 'Bash'
    );
    if (broadAllow) {
      findings.push({
        ruleId: 'PG-MCP-003',
        severity: 'HIGH',
        cwe: 'CWE-250',
        title: 'Unrestricted wildcard Bash permission in agent settings',
        file: file.path,
        line: findLine(file.content, broadAllow),
        evidence: `"allow": [..., "${broadAllow}", ...]`,
        message: `Project agent settings grant unrestricted "${broadAllow}" execution without command scoping.`,
        remediation: `Restrict permissions.allow to explicit safe commands (e.g., "Bash(npm test)", "Bash(git status)").`,
      });
    }
  }

  return findings;
}
