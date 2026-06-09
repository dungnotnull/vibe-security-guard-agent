import fs from 'fs';
import path from 'path';
import { SecurityFinding, ScanResult, ScanStats, Severity } from '../../types';

export function generateJsonReport(result: ScanResult): string {
  return JSON.stringify(
    {
      generated_at: new Date().toISOString(),
      exit_code: result.exit_code,
      stats: result.stats,
      findings: result.findings,
    },
    null,
    2,
  );
}

export function generateMarkdownReport(result: ScanResult): string {
  const lines: string[] = [];
  lines.push('## 🔒 Security Guard Report');
  lines.push('');
  lines.push(
    `**Scan Summary**: Found ${result.stats.total_findings} finding(s) — ` +
      `🔴 ${result.stats.by_severity.CRITICAL || 0} CRITICAL, ` +
      `🟠 ${result.stats.by_severity.HIGH || 0} HIGH, ` +
      `🟡 ${result.stats.by_severity.MEDIUM || 0} MEDIUM, ` +
      `🔵 ${result.stats.by_severity.LOW || 0} LOW, ` +
      `⚪ ${result.stats.by_severity.INFO || 0} INFO`,
  );
  lines.push(
    `**Files scanned**: ${result.stats.files_scanned} | **Scan duration**: ${(result.stats.scan_duration_ms / 1000).toFixed(1)}s`,
  );

  if (result.stats.errors.length > 0) {
    lines.push('');
    lines.push('**⚠️ Scan errors**:');
    for (const err of result.stats.errors) {
      lines.push(`- ${err}`);
    }
  }

  lines.push('');
  lines.push('---');
  lines.push('');

  // Group by severity
  const severities: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
  const emoji: Record<Severity, string> = {
    CRITICAL: '🔴',
    HIGH: '🟠',
    MEDIUM: '🟡',
    LOW: '🔵',
    INFO: '⚪',
  };

  for (const sev of severities) {
    const findings = result.findings.filter((f) => f.severity === sev);
    if (findings.length === 0) continue;

    for (const f of findings) {
      lines.push(`### ${emoji[sev]} ${sev} — ${f.message}`);
      lines.push(`**File**: \`${f.file}\`, Lines ${f.line_start}-${f.line_end}`);
      lines.push(`**CWE**: ${f.cwe_id} | **Category**: ${f.category} | **Confidence**: ${f.confidence}`);
      lines.push('');

      if (f.explanation_vi.risk) {
        lines.push(`**Rủi ro**: ${f.explanation_vi.risk}`);
        lines.push('');
      }
      if (f.explanation_vi.attack_scenario) {
        lines.push(`**Kẻ tấn công có thể**: ${f.explanation_vi.attack_scenario}`);
        lines.push('');
      }
      if (f.explanation_vi.fix_rationale) {
        lines.push(`**Cách sửa**: ${f.explanation_vi.fix_rationale}`);
        lines.push('');
      }

      if (f.vulnerable_code) {
        lines.push('**Vulnerable code**:');
        lines.push('```');
        lines.push(f.vulnerable_code.trim());
        lines.push('```');
        lines.push('');
      }

      if (f.patch && f.patch.diff) {
        lines.push('**Suggested fix**:');
        lines.push('```diff');
        lines.push(f.patch.diff.trim());
        lines.push('```');
        lines.push('');
      }

      if (f.requires_manual_review) {
        lines.push(`⚠️ **Requires manual review**: ${f.manual_review_reason || 'N/A'}`);
        lines.push('');
      }

      lines.push('---');
      lines.push('');
    }
  }

  if (result.findings.length === 0) {
    lines.push('✅ **No vulnerabilities found.**');
  }

  return lines.join('\n');
}

export function generateSarifReport(result: ScanResult): string {
  const severityToSarif: Record<Severity, string> = {
    CRITICAL: 'error',
    HIGH: 'error',
    MEDIUM: 'warning',
    LOW: 'note',
    INFO: 'note',
  };

  const uniqueRules: Record<string, { id: string; name: string; shortDescription: string }> = {};
  for (const f of result.findings) {
    if (!uniqueRules[f.rule_id]) {
      uniqueRules[f.rule_id] = {
        id: f.rule_id,
        name: f.rule_id,
        shortDescription: f.message,
      };
    }
  }

  const sarif = {
    version: '2.1.0',
    $schema:
      'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    runs: [
      {
        tool: {
          driver: {
            name: 'vibe-security-guard',
            version: '0.1.0',
            informationUri: 'https://github.com/vibe-security-guard',
            rules: Object.values(uniqueRules).map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.shortDescription },
            })),
          },
        },
        results: result.findings.map((f) => ({
          ruleId: f.rule_id,
          level: severityToSarif[f.severity],
          message: { text: f.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: f.file },
                region: { startLine: f.line_start, endLine: f.line_end },
              },
            },
          ],
          properties: {
            severity: f.severity,
            category: f.category,
            cwe_id: f.cwe_id,
            confidence: f.confidence,
          },
        })),
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function saveReport(
  result: ScanResult,
  outputDir: string,
  formats: Array<'json' | 'markdown' | 'sarif'> = ['json', 'markdown', 'sarif'],
): Record<string, string> {
  const outputs: Record<string, string> = {};

  if (!fs.existsSync(outputDir)) {
    fs.mkdirSync(outputDir, { recursive: true });
  }

  if (formats.includes('json')) {
    const jsonPath = path.join(outputDir, 'security-report.json');
    fs.writeFileSync(jsonPath, generateJsonReport(result), 'utf-8');
    outputs.json = jsonPath;
  }

  if (formats.includes('markdown')) {
    const mdPath = path.join(outputDir, 'security-report.md');
    fs.writeFileSync(mdPath, generateMarkdownReport(result), 'utf-8');
    outputs.markdown = mdPath;
  }

  if (formats.includes('sarif')) {
    const sarifPath = path.join(outputDir, 'security-report.sarif');
    fs.writeFileSync(sarifPath, generateSarifReport(result), 'utf-8');
    outputs.sarif = sarifPath;
  }

  return outputs;
}

export function computeExitCode(findings: SecurityFinding[]): 0 | 1 | 2 | 3 | 4 {
  const has = (s: Severity) => findings.some((f) => f.severity === s);
  if (has('CRITICAL')) return 3;
  if (has('HIGH')) return 2;
  if (has('MEDIUM')) return 1;
  return 0;
}

export function computeStats(
  findings: SecurityFinding[],
  totalFiles: number,
  scannedFiles: number,
  durationMs: number,
  llmCalls: number,
  errors: string[],
): ScanStats {
  const by_severity: Record<Severity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };
  for (const f of findings) {
    by_severity[f.severity]++;
  }

  return {
    total_files: totalFiles,
    files_scanned: scannedFiles,
    total_findings: findings.length,
    by_severity,
    scan_duration_ms: durationMs,
    llm_calls_made: llmCalls,
    errors,
  };
}
