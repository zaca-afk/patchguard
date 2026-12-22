import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanPaths, formatReport, loadBaseline } from '../src/index.js';

function sanitizeOutputValue(val) {
  return String(val ?? '').replace(/[\r\n]+/g, ' ').trim();
}

function shouldFail(summary, threshold) {
  const lvl = String(threshold || 'critical').toLowerCase();
  if (lvl === 'none') return false;
  if (lvl === 'medium') return summary.total > 0;
  if (lvl === 'high') return summary.critical > 0 || summary.high > 0;
  return summary.critical > 0;
}

function main() {
  const target = (process.env.INPUT_PATH || '.').trim() || '.';
  const format = (process.env.INPUT_FORMAT || 'pr-comment').trim() || 'pr-comment';
  const failOn = (process.env.INPUT_FAIL_ON || 'critical').trim() || 'critical';
  const sarifFile = (process.env.INPUT_SARIF_FILE || '').trim();
  const baselinePath = (process.env.INPUT_BASELINE || '').trim();
  const sinceRef = (process.env.INPUT_SINCE || '').trim();
  const writeSummaryRaw = (process.env.INPUT_WRITE_SUMMARY ?? 'true').trim().toLowerCase();
  const writeSummary = writeSummaryRaw !== 'false';

  const scanOpts = {};
  if (sinceRef) scanOpts.since = sinceRef;
  if (baselinePath) scanOpts.baseline = loadBaseline(baselinePath);

  const report = scanPaths([target], scanOpts);

  const primaryOutput = formatReport(report, format, { color: false });
  const tempDir = process.env.RUNNER_TEMP || os.tmpdir();
  fs.mkdirSync(tempDir, { recursive: true });
  const reportFile = path.join(tempDir, 'patchguard-report.out');
  fs.writeFileSync(reportFile, primaryOutput + '\n', 'utf8');
  process.stdout.write(primaryOutput + '\n');

  if (sarifFile) {
    const sarifAbs = path.resolve(sarifFile);
    fs.mkdirSync(path.dirname(sarifAbs), { recursive: true });
    fs.writeFileSync(sarifAbs, formatReport(report, 'sarif') + '\n', 'utf8');
  }

  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (writeSummary && summaryPath) {
    const mdSummary = formatReport(report, 'pr-comment');
    fs.appendFileSync(summaryPath, mdSummary + '\n', 'utf8');
  }

  const outputPath = process.env.GITHUB_OUTPUT;
  if (outputPath) {
    const lines = [
      `score=${sanitizeOutputValue(report.summary.score)}`,
      `verdict=${sanitizeOutputValue(report.summary.verdict)}`,
      `critical_count=${sanitizeOutputValue(report.summary.critical)}`,
      `report_file=${sanitizeOutputValue(reportFile)}`,
    ];
    fs.appendFileSync(outputPath, lines.join('\n') + '\n', 'utf8');
  }

  process.exit(shouldFail(report.summary, failOn) ? 1 : 0);
}

try {
  main();
} catch (err) {
  process.stderr.write(`PatchGuard action error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(2);
}
