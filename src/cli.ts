import fs from 'fs';
import dotenv from 'dotenv';
import { SecurityOrchestrator } from './agents/orchestrator';
import { LLMClient } from './tools/llm-client';
import { saveReport } from './agents/report-generator/index';
import { Severity, ScanMode } from './types';
import { program } from 'commander';

dotenv.config();

const pkg = JSON.parse(
  fs.readFileSync(require.resolve('../package.json'), 'utf-8'),
);

program
  .name('vibe-security')
  .description('Security guard for AI-generated code')
  .version(pkg.version);

program
  .command('scan')
  .description('Scan files for security vulnerabilities')
  .option('-d, --dir <directory>', 'Directory to scan', '.')
  .option('-f, --files <files...>', 'Specific files to scan')
  .option(
    '-m, --mode <mode>',
    'Scan mode: fast (Semgrep only) or full (Semgrep + LLM)',
    'fast',
  )
  .option(
    '--fail-on <severities...>',
    'Severities that cause non-zero exit (CRITICAL, HIGH, MEDIUM)',
    'CRITICAL,HIGH,MEDIUM',
  )
  .option('--include <patterns...>', 'File patterns to include (glob)')
  .option('--exclude <patterns...>', 'File patterns to exclude (glob)')
  .option('-o, --output <dir>', 'Output directory for reports', './security-reports')
  .action(async (options) => {
    const mode: ScanMode =
      options.mode === 'full' ? 'full' : 'fast';
    const failOn = (options.failOn || '')
      .split(',')
      .map((s: string) => s.trim().toUpperCase() as Severity)
      .filter((s: string) => ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].includes(s));

    const llmClient = new LLMClient();
    const orchestrator = new SecurityOrchestrator(llmClient);

    if (options.include) {
      console.log(`📋 Include patterns: ${options.include.join(', ')}`);
    }
    if (options.exclude) {
      console.log(`📋 Exclude patterns: ${options.exclude.join(', ')}`);
    }

    console.log(`🔒 vibe-security-guard | mode: ${mode} | scanning...\n`);

    const result = await orchestrator.scan({
      files: options.files,
      directory: options.dir,
      mode,
      fail_on: failOn,
    });

    // Print summary
    const s = result.stats;
    console.log(
      `\n✅ Scan complete (${(s.scan_duration_ms / 1000).toFixed(1)}s) | ` +
        `${s.files_scanned} files scanned | ${s.total_findings} findings`,
    );
    if (s.by_severity.CRITICAL) console.log(`  🔴 ${s.by_severity.CRITICAL} CRITICAL`);
    if (s.by_severity.HIGH) console.log(`  🟠 ${s.by_severity.HIGH} HIGH`);
    if (s.by_severity.MEDIUM) console.log(`  🟡 ${s.by_severity.MEDIUM} MEDIUM`);
    if (s.by_severity.LOW) console.log(`  🔵 ${s.by_severity.LOW} LOW`);
    if (s.by_severity.INFO) console.log(`  ⚪ ${s.by_severity.INFO} INFO`);
    if (s.errors.length > 0) {
      console.log(`\n⚠️  ${s.errors.length} scan error(s):`);
      s.errors.forEach((e) => console.log(`  - ${e}`));
    }

    // Save reports
    const outputs = saveReport(result, options.output);
    console.log(`\n📄 Reports saved:`);
    for (const [format, filePath] of Object.entries(outputs)) {
      console.log(`  ${format}: ${filePath}`);
    }

    process.exit(result.exit_code);
  });

program
  .command('report')
  .description('Generate a report from last scan results')
  .option('-i, --input <file>', 'Input JSON report file', './security-reports/security-report.json')
  .option('-o, --output <dir>', 'Output directory', './security-reports')
  .action(async (options) => {
    if (!fs.existsSync(options.input)) {
      console.error(`❌ Report file not found: ${options.input}`);
      process.exit(1);
    }
    const data = JSON.parse(fs.readFileSync(options.input, 'utf-8'));
    const outputs = saveReport(data, options.output);
    console.log('📄 Reports generated:');
    for (const [format, filePath] of Object.entries(outputs)) {
      console.log(`  ${format}: ${filePath}`);
    }
    process.exit(0);
  });

program
  .command('fix')
  .description('Generate patches for findings in a scan report')
  .option('-i, --input <file>', 'Input JSON report file', './security-reports/security-report.json')
  .action(async (options) => {
    if (!fs.existsSync(options.input)) {
      console.error(`❌ Report file not found: ${options.input}`);
      process.exit(1);
    }
    const data = JSON.parse(fs.readFileSync(options.input, 'utf-8'));
    const findingsWithPatches = (data.findings || []).filter(
      (f: any) => f.patch && f.patch.diff,
    );

    if (findingsWithPatches.length === 0) {
      console.log('No patches available in report.');
      process.exit(0);
    }

    console.log(`Found ${findingsWithPatches.length} patches:\n`);
    for (const f of findingsWithPatches) {
      console.log(`### ${f.file} (${f.severity})`);
      console.log(f.patch.diff);
      console.log('');
    }

    process.exit(0);
  });

program.parse();
