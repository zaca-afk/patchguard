import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export function fingerprintFinding(finding) {
  const raw = `${finding.ruleId}::${finding.file}::${String(finding.evidence || '').trim()}`;
  return crypto.createHash('sha256').update(raw, 'utf8').digest('hex').slice(0, 16);
}

export function createBaselineObject(report) {
  const entries = (report.findings || []).map((f) => ({
    fingerprint: fingerprintFinding(f),
    ruleId: f.ruleId,
    file: f.file,
    line: f.line,
  }));
  const seen = new Set();
  const uniqueEntries = [];
  for (const e of entries) {
    if (!seen.has(e.fingerprint)) {
      seen.add(e.fingerprint);
      uniqueEntries.push(e);
    }
  }
  return {
    tool: 'patchguard',
    schemaVersion: 1,
    generatedAt: new Date().toISOString(),
    count: uniqueEntries.length,
    entries: uniqueEntries,
  };
}

export function loadBaseline(filePath) {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Baseline file not found: ${abs}`);
  }
  const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
  if (!parsed || !Array.isArray(parsed.entries)) {
    throw new Error(`Invalid PatchGuard baseline format: ${abs}`);
  }
  return parsed;
}

export function writeBaseline(filePath, report) {
  const abs = path.resolve(filePath);
  const obj = createBaselineObject(report);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  return { absPath: abs, baseline: obj };
}

export function filterByBaseline(findings, baselineObj) {
  if (!baselineObj || !Array.isArray(baselineObj.entries)) {
    return { activeFindings: findings, suppressedCount: 0 };
  }
  const known = new Set(baselineObj.entries.map((e) => e.fingerprint));
  const activeFindings = [];
  let suppressedCount = 0;
  for (const f of findings) {
    if (known.has(fingerprintFinding(f))) {
      suppressedCount++;
    } else {
      activeFindings.push(f);
    }
  }
  return { activeFindings, suppressedCount };
}
