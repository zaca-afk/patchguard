import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { runAllRules, RULE_CATALOG } from './rules/index.js';
import { filterByBaseline } from './baseline.js';
import { VERSION } from './version.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  '.turbo',
  'coverage',
  '.vercel',
  '.output',
  '.svelte-kit',
  '__pycache__',
]);

const MAX_FILE_BYTES = 512 * 1024;
const SEVERITY_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

const TEXT_EXTENSIONS = new Set([
  '.sql',
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '.mjs',
  '.cjs',
  '.json',
  '.yml',
  '.yaml',
  '.toml',
  '.env',
  '.md',
  '.txt',
  '.cfg',
  '.ini',
]);

function isTextCandidate(filename) {
  const base = filename.toLowerCase();
  if (base === '.gitignore' || base.startsWith('.env') || base === '.mcp.json') {
    return true;
  }
  const ext = path.extname(base);
  return TEXT_EXTENSIONS.has(ext);
}

function isLikelyBinary(buf) {
  const len = Math.min(buf.length, 4096);
  for (let i = 0; i < len; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function walkDir(dir, baseRoot, outFiles, seenPaths) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isSymbolicLink()) continue;

    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkDir(fullPath, baseRoot, outFiles, seenPaths);
      continue;
    }

    if (!entry.isFile()) continue;
    if (!isTextCandidate(entry.name)) continue;
    if (seenPaths.has(fullPath)) continue;

    let stat;
    try {
      stat = fs.statSync(fullPath);
    } catch {
      continue;
    }
    if (stat.size > MAX_FILE_BYTES) continue;

    let buf;
    try {
      buf = fs.readFileSync(fullPath);
    } catch {
      continue;
    }
    if (isLikelyBinary(buf)) continue;

    seenPaths.add(fullPath);
    outFiles.push({
      path: toPosix(path.relative(baseRoot, fullPath)),
      absPath: fullPath,
      size: stat.size,
      content: buf.toString('utf8'),
    });
  }
}

export function computeSummary(findings, filesScanned, extra = {}) {
  let critical = 0;
  let high = 0;
  let medium = 0;
  for (const f of findings) {
    if (f.severity === 'CRITICAL') critical++;
    else if (f.severity === 'HIGH') high++;
    else medium++;
  }
  const score = Math.max(0, Math.min(100, 100 - 25 * critical - 10 * high - 3 * medium));
  let verdict = 'READY';
  if (critical > 0) verdict = 'BLOCK';
  else if (high > 0 || score < 80) verdict = 'FIX_FIRST';

  return {
    filesScanned,
    critical,
    high,
    medium,
    total: findings.length,
    suppressedByBaseline: extra.suppressedByBaseline || 0,
    score,
    verdict,
    ruleCount: RULE_CATALOG.length,
  };
}

function getChangedFiles(baseRoot, sinceRef, changedOnly) {
  const changed = new Set();
  const addLines = (out) => {
    for (const raw of out.split(/\r?\n/)) {
      const trimmed = raw.trim();
      if (trimmed) changed.add(trimmed.split('\\').join('/'));
    }
  };
  if (sinceRef) {
    const out = execFileSync('git', ['diff', '--name-only', `${sinceRef}...HEAD`], {
      cwd: baseRoot,
      encoding: 'utf8',
    });
    addLines(out);
  }
  if (changedOnly) {
    const statusOut = execFileSync('git', ['status', '--porcelain'], {
      cwd: baseRoot,
      encoding: 'utf8',
    });
    for (const line of statusOut.split(/\r?\n/)) {
      if (line.length > 3) {
        const filePart = line.slice(3).trim();
        const renamed = filePart.includes(' -> ') ? filePart.split(' -> ').pop() : filePart;
        changed.add(renamed.split('\\').join('/'));
      }
    }
  }
  return changed;
}

export function scanPaths(targets, options = {}) {
  const startMs = Date.now();
  const resolvedTargets = (Array.isArray(targets) ? targets : [targets]).map((t) =>
    path.resolve(t || '.')
  );
  const baseRoot =
    resolvedTargets.length === 1 && fs.existsSync(resolvedTargets[0]) && fs.statSync(resolvedTargets[0]).isDirectory()
      ? resolvedTargets[0]
      : path.resolve(options.baseRoot || process.cwd());

  const files = [];
  const seenPaths = new Set();

  for (const target of resolvedTargets) {
    if (!fs.existsSync(target)) {
      throw new Error(`Target path does not exist: ${target}`);
    }
    const stat = fs.statSync(target);
    if (stat.isFile()) {
      if (stat.size <= MAX_FILE_BYTES && !seenPaths.has(target)) {
        const buf = fs.readFileSync(target);
        if (!isLikelyBinary(buf)) {
          seenPaths.add(target);
          files.push({
            path: toPosix(path.relative(baseRoot, target)),
            absPath: target,
            size: stat.size,
            content: buf.toString('utf8'),
          });
        }
      }
    } else if (stat.isDirectory()) {
      walkDir(target, baseRoot, files, seenPaths);
    }
  }

  // Capture rootFiles (e.g. .gitignore) when scanning a single repo directory
  const rootFiles = {};
  if (resolvedTargets.length === 1 && fs.statSync(resolvedTargets[0]).isDirectory()) {
    const gitignorePath = path.join(resolvedTargets[0], '.gitignore');
    if (fs.existsSync(gitignorePath) && fs.statSync(gitignorePath).isFile()) {
      rootFiles['.gitignore'] = fs.readFileSync(gitignorePath, 'utf8');
    }
  } else {
    const gi = files.find((f) => f.path === '.gitignore');
    if (gi) rootFiles['.gitignore'] = gi.content;
  }

  const rawFindings = runAllRules(files, rootFiles, { categories: options.categories });

  // Deduplicate by (ruleId, file, line)
  const dedupMap = new Map();
  for (const f of rawFindings) {
    const key = `${f.ruleId}::${f.file}::${f.line}`;
    if (!dedupMap.has(key)) {
      dedupMap.set(key, f);
    }
  }

  let findings = Array.from(dedupMap.values());

  // Git diff filter: keep full cross-file context during rule execution,
  // then restrict reported findings to changed files only.
  let diffFilterActive = false;
  if (options.since || options.changedOnly) {
    const changedSet = getChangedFiles(baseRoot, options.since, options.changedOnly);
    diffFilterActive = true;
    findings = findings.filter((f) => changedSet.has(f.file));
  }

  let suppressedByBaseline = 0;
  if (options.baseline) {
    const filtered = filterByBaseline(findings, options.baseline);
    findings = filtered.activeFindings;
    suppressedByBaseline = filtered.suppressedCount;
  }

  findings.sort((a, b) => {
    const sa = SEVERITY_ORDER[a.severity] ?? 9;
    const sb = SEVERITY_ORDER[b.severity] ?? 9;
    if (sa !== sb) return sa - sb;
    if (a.file !== b.file) return a.file.localeCompare(b.file);
    return a.line - b.line;
  });

  const summary = computeSummary(findings, files.length, { suppressedByBaseline });

  return {
    tool: 'patchguard',
    version: VERSION,
    targets: resolvedTargets.map((t) => toPosix(t)),
    baseRoot: toPosix(baseRoot),
    durationMs: Date.now() - startMs,
    diffFilterActive,
    summary,
    findings,
  };
}

export function scanRepository(targetDir = '.', options = {}) {
  return scanPaths([targetDir], options);
}
