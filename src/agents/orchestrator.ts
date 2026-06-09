import fs from 'fs';
import path from 'path';
import { SemgrepRunner } from '../tools/semgrep-wrapper';
import { ParallelSemgrepRunner } from './sast-scanner/parallel-runner';
import { RuleRegistry } from './sast-scanner/rule-registry';
import { LLMClient } from '../tools/llm-client';
import { LLMAnalyzer, shouldEscalateToLLM } from './llm-analyzer/index';
import { PatchGenerator } from './patch-generator/index';
import { ExplanationGenerator } from './explanation-generator/index';
import { maskSecrets } from './secret-masker';
import { extractAnalysisContext } from './context-extractor';
import { filterScannableFiles, getGitDiffFiles, getGitTrackedFiles } from '../tools/diff-parser';
import { validatePatch } from '../tools/patch-validator';
import { deduplicateFindings, mergeFindings } from './report-generator/deduplicator';
import { computeConfidenceScore } from './llm-analyzer/confidence-scorer';
import {
  computeStats,
  computeExitCode,
  saveReport,
} from './report-generator/index';
import {
  SecurityFinding,
  SemgrepFinding,
  ScanResult,
  ScanOptions,
  Severity,
  OwaspCategory,
  ExplanationVI,
  Confidence,
  DetectedBy,
} from '../types';

const SEVERITY_MAP: Record<string, Severity> = {
  ERROR: 'HIGH',
  WARNING: 'MEDIUM',
  INFO: 'LOW',
};

const RULE_TO_CWE: Record<string, { cwe: string; category: OwaspCategory }> = {
  'sql-injection': { cwe: 'CWE-89', category: 'A03_INJECTION' },
  'command-injection': { cwe: 'CWE-78', category: 'A03_INJECTION' },
  'ssrf': { cwe: 'CWE-918', category: 'A10_SSRF' },
  'md5': { cwe: 'CWE-327', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'sha1': { cwe: 'CWE-327', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'password': { cwe: 'CWE-327', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'crypto': { cwe: 'CWE-327', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'random': { cwe: 'CWE-330', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'jwt': { cwe: 'CWE-287', category: 'A07_AUTH_SESSION_FAILURES' },
  'auth': { cwe: 'CWE-306', category: 'A01_BROKEN_ACCESS_CONTROL' },
  'secret': { cwe: 'CWE-798', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'hardcoded': { cwe: 'CWE-798', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'error': { cwe: 'CWE-209', category: 'A05_SECURITY_MISCONFIGURATION' },
  'stack': { cwe: 'CWE-209', category: 'A05_SECURITY_MISCONFIGURATION' },
  'log': { cwe: 'CWE-532', category: 'A09_LOGGING_MONITORING_FAILURES' },
  'cors': { cwe: 'CWE-614', category: 'A05_SECURITY_MISCONFIGURATION' },
  'eval': { cwe: 'CWE-94', category: 'A03_INJECTION' },
  'xss': { cwe: 'CWE-79', category: 'A03_INJECTION' },
  'csrf': { cwe: 'CWE-352', category: 'A01_BROKEN_ACCESS_CONTROL' },
  'idor': { cwe: 'CWE-639', category: 'A01_BROKEN_ACCESS_CONTROL' },
  'deserial': { cwe: 'CWE-502', category: 'A08_SOFTWARE_INTEGRITY_FAILURES' },
  'path-traversal': { cwe: 'CWE-22', category: 'A01_BROKEN_ACCESS_CONTROL' },
  'innerhtml': { cwe: 'CWE-79', category: 'A03_INJECTION' },
  'redirect': { cwe: 'CWE-601', category: 'A01_BROKEN_ACCESS_CONTROL' },
  'rate-limit': { cwe: 'CWE-307', category: 'A07_AUTH_SESSION_FAILURES' },
  'mass-assignment': { cwe: 'CWE-915', category: 'A04_INSECURE_DESIGN' },
  'prototype': { cwe: 'CWE-1321', category: 'A08_SOFTWARE_INTEGRITY_FAILURES' },
  'serialize': { cwe: 'CWE-502', category: 'A08_SOFTWARE_INTEGRITY_FAILURES' },
  'unserialize': { cwe: 'CWE-502', category: 'A08_SOFTWARE_INTEGRITY_FAILURES' },
  'file-inclusion': { cwe: 'CWE-98', category: 'A03_INJECTION' },
  'allow-url': { cwe: 'CWE-98', category: 'A03_INJECTION' },
  'debug-enabled': { cwe: 'CWE-489', category: 'A05_SECURITY_MISCONFIGURATION' },
  'include': { cwe: 'CWE-98', category: 'A03_INJECTION' },
  'template-xss': { cwe: 'CWE-79', category: 'A03_INJECTION' },
  'tls': { cwe: 'CWE-319', category: 'A02_CRYPTOGRAPHIC_FAILURES' },
  'csrf-disabled': { cwe: 'CWE-352', category: 'A01_BROKEN_ACCESS_CONTROL' },
  'raw-sql': { cwe: 'CWE-89', category: 'A03_INJECTION' },
};

export class SecurityOrchestrator {
  private semgrep: SemgrepRunner;
  private parallelRunner: ParallelSemgrepRunner;
  private ruleRegistry: RuleRegistry;
  private llmClient: LLMClient;
  private llmAnalyzer: LLMAnalyzer;
  private patchGenerator: PatchGenerator;
  private explanationGenerator: ExplanationGenerator;
  private mode: 'fast' | 'full';

  constructor(llmClient?: LLMClient, semgrepOptions?: { rulesPath?: string }) {
    const rulesPath = semgrepOptions?.rulesPath;
    this.semgrep = new SemgrepRunner(semgrepOptions);
    this.parallelRunner = new ParallelSemgrepRunner({ rulesPath, concurrency: 4 });
    this.ruleRegistry = new RuleRegistry(rulesPath);
    this.llmClient = llmClient || new LLMClient();
    this.llmAnalyzer = new LLMAnalyzer(this.llmClient);
    this.patchGenerator = new PatchGenerator(this.llmClient);
    this.explanationGenerator = new ExplanationGenerator(this.llmClient);
    this.mode = 'full';
  }

  getRuleRegistry(): RuleRegistry {
    return this.ruleRegistry;
  }

  getRuleStats() {
    return this.ruleRegistry.getStats();
  }

  async scan(options: ScanOptions): Promise<ScanResult> {
    const startTime = Date.now();
    const errors: string[] = [];
    let llmCalls = 0;
    this.mode = options.mode;

    const files = await this.resolveFiles(options);
    const classifications = filterScannableFiles(files);
    const scannableFiles = classifications.map((c) => c.path);

    if (scannableFiles.length === 0) {
      return {
        findings: [],
        stats: computeStats([], files.length, 0, Date.now() - startTime, 0, []),
        exit_code: 0,
      };
    }

    let semgrepFindings: SemgrepFinding[] = [];
    try {
      const configs = this.ruleRegistry.getRulesConfigForScan(scannableFiles);
      if (scannableFiles.length > 20) {
        const result = await this.parallelRunner.scanFiles(scannableFiles);
        semgrepFindings = result.findings;
        result.errors.forEach((e: string) => errors.push(e));
        const configResult = await this.parallelRunner.scanWithMultipleConfigs(scannableFiles, configs);
        semgrepFindings = [...semgrepFindings, ...configResult.findings];
        configResult.errors.forEach((e: string) => errors.push(e));
      } else {
        const result = await this.parallelRunner.scanWithMultipleConfigs(scannableFiles, configs);
        semgrepFindings = result.findings;
        result.errors.forEach((e: string) => errors.push(e));
      }
    } catch (err) {
      errors.push(`Semgrep scan error: ${err instanceof Error ? err.message : 'unknown'}`);
    }

    let securityFindings: SecurityFinding[] = semgrepFindings.map((f) =>
      this.semgrepToSecurityFinding(f),
    );

    const dedupResult = deduplicateFindings(securityFindings);
    securityFindings = dedupResult.findings;

    if (this.mode === 'full' && this.llmClient.isConfigured()) {
      const escalatedFindings = securityFindings.filter((f) =>
        ['CRITICAL', 'HIGH'].includes(f.severity),
      );

      for (const finding of escalatedFindings) {
        const sf = semgrepFindings.find((s) => s.rule_id === finding.rule_id);
        if (!sf) continue;

        try {
          const fileContent = this.readFileContent(finding.file);
          const { masked } = maskSecrets(fileContent);
          const verification = await this.llmAnalyzer.verifyFinding(sf, masked);
          llmCalls++;

          if (!verification.is_real_vulnerability) {
            securityFindings = securityFindings.filter((f) => f.id !== finding.id);
            continue;
          }

          finding.confidence = verification.confidence;
          if (verification.exploitation_scenario) {
            finding.explanation_vi.attack_scenario = verification.exploitation_scenario;
          }
          if (verification.confidence === 'LOW') {
            finding.false_positive_likelihood = 'HIGH';
          }
        } catch (err) {
          errors.push(`LLM verification error for ${finding.file}: ${err instanceof Error ? err.message : 'unknown'}`);
        }
      }

      for (const finding of securityFindings) {
        if (finding.requires_manual_review) continue;
        if (finding.confidence === 'LOW') {
          finding.requires_manual_review = true;
          finding.manual_review_reason = 'Low confidence finding requires human review';
          continue;
        }

        try {
          const fileContent = this.readFileContent(finding.file);
          const { masked } = maskSecrets(fileContent);
          const patchResult = await this.patchGenerator.generatePatch(finding, masked);
          llmCalls++;

          if (patchResult.success && patchResult.patch) {
            finding.patch = patchResult.patch;
          } else if (patchResult.requires_manual_review) {
            finding.requires_manual_review = true;
            finding.manual_review_reason = patchResult.manual_review_reason;
          }
        } catch (err) {
          errors.push(`Patch generation error for ${finding.file}: ${err instanceof Error ? err.message : 'unknown'}`);
        }
      }

      // Deep analysis on high-risk files with no Semgrep findings
      const highRiskFiles = classifications
        .filter((c) => c.priority === 'high')
        .map((c) => c.path);

      for (const file of highRiskFiles) {
        try {
          const fileContent = this.readFileContent(file);
          const { masked } = maskSecrets(fileContent);
          const deepFindings = await this.llmAnalyzer.deepAnalyze(file, masked);
          llmCalls++;

          for (const df of deepFindings) {
            df.explanation_vi = this.explanationGenerator.generateBasicExplanation(df);
            securityFindings.push(df);
          }
        } catch {
          // Deep analysis is best-effort
        }
      }
    }

    securityFindings = this.explanationGenerator.enrichFindings(securityFindings);

    const criticalPatterns = [
      'sql-injection', 'command-injection', 'eval-user-input', 'eval-user',
      'jwt-algorithm-none', 'jwt-algorithm', 'hardcoded-cred', 'hardcoded-secret',
      'deserialization', 'sql-injection-concat', 'php-eval', 'file-inclusion',
      'path-traversal', 'xss-innerhtml', 'xss-doc-write',
    ];
    for (const finding of securityFindings) {
      const idLower = finding.rule_id.toLowerCase();
      if (criticalPatterns.some((p) => idLower.includes(p))) {
        finding.severity = 'CRITICAL';
      }
      if (finding.cwe_id === 'CWE-89' || finding.cwe_id === 'CWE-78' ||
        finding.cwe_id === 'CWE-94' || finding.cwe_id === 'CWE-98' ||
        finding.cwe_id === 'CWE-798' || finding.cwe_id === 'CWE-502' ||
        finding.cwe_id === 'CWE-79' || finding.cwe_id === 'CWE-22') {
        finding.severity = 'CRITICAL';
      }
    }

    const exitCode = computeExitCode(securityFindings);
    const stats = computeStats(
      securityFindings,
      files.length,
      scannableFiles.length,
      Date.now() - startTime,
      llmCalls,
      errors,
    );

    return { findings: securityFindings, stats, exit_code: exitCode };
  }

  private async resolveFiles(options: ScanOptions): Promise<string[]> {
    if (options.files && options.files.length > 0) {
      return options.files;
    }

    const cwd = options.directory || process.cwd();
    const diffFiles = getGitDiffFiles(cwd);
    if (diffFiles.length > 0) return diffFiles;

    const trackedFiles = getGitTrackedFiles(cwd);
    if (trackedFiles.length > 0) return trackedFiles;

    return this.walkDirectory(cwd);
  }

  private readFileContent(filePath: string): string {
    const absPath = path.isAbsolute(filePath)
      ? filePath
      : path.resolve(process.cwd(), filePath);
    if (fs.existsSync(absPath)) {
      return fs.readFileSync(absPath, 'utf-8');
    }
    return '';
  }

  private walkDirectory(dir: string): string[] {
    const results: string[] = [];
    try {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const fullPath = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!['node_modules', '.git', 'dist', '.semgrep', 'coverage', '__pycache__', '.venv'].includes(entry.name)) {
            results.push(...this.walkDirectory(fullPath));
          }
        } else {
          results.push(fullPath);
        }
      }
    } catch {
      // Skip directories we can't read
    }
    return results;
  }

  private inferCweAndCategory(ruleId: string): { cwe: string; category: OwaspCategory } {
    const lower = ruleId.toLowerCase();
    for (const [key, value] of Object.entries(RULE_TO_CWE)) {
      if (lower.includes(key)) return value;
    }
    return { cwe: 'CWE-unknown', category: 'A03_INJECTION' };
  }

  private inferExplanationVI(ruleId: string): ExplanationVI {
    const template = this.explanationGenerator.getTemplate(ruleId);
    if (template) return template;

    const lower = ruleId.toLowerCase();
    if (lower.includes('xss')) {
      return this.explanationGenerator.getTemplate('xss') || {
        risk: '🔴 Cross-Site Scripting (XSS): Dữ liệu người dùng hiển thị không qua escape.',
        attack_scenario: 'Kẻ tấn công chèn script độc vào trang web, đánh cắp cookie, session, hoặc redirect người dùng.',
        fix_rationale: 'Luôn escape output trước khi hiển thị. React JSX tự động escape, dùng htmlspecialchars() trong PHP, DOMPurify nếu cần HTML.',
      };
    }
    if (lower.includes('path')) {
      return {
        risk: '🟠 Path Traversal: Tên file từ người dùng có thể bị lợi dụng để truy cập file hệ thống.',
        attack_scenario: "Kẻ tấn công gửi filename = '../../../etc/passwd' để đọc file nhạy cảm.",
        fix_rationale: 'Luôn resolve và kiểm tra path nằm trong thư mục cho phép. Dùng random filename (UUID) thay vì lấy từ user.',
      };
    }

    return {
      risk: `Phát hiện lỗ hổng bảo mật bởi rule: ${ruleId}`,
      attack_scenario: 'Cần phân tích thêm để xác định kịch bản khai thác cụ thể.',
      fix_rationale: 'Tham khảo tài liệu OWASP hoặc CVE để biết cách khắc phục.',
    };
  }

  private semgrepToSecurityFinding(f: SemgrepFinding): SecurityFinding {
    const { cwe, category } = this.inferCweAndCategory(f.rule_id);
    const explanation_vi = this.inferExplanationVI(f.rule_id);
    const severity = SEVERITY_MAP[f.severity] || 'LOW';

    return {
      id: `SG-${f.rule_id}-${f.file}-${f.line_start}-${Date.now()}`,
      rule_id: f.rule_id,
      file: f.file,
      line_start: f.line_start,
      line_end: f.line_end,
      severity,
      category,
      cwe_id: cwe,
      vulnerable_code: f.vulnerable_code,
      message: f.message,
      explanation_vi,
      requires_manual_review: severity === 'CRITICAL',
      manual_review_reason: severity === 'CRITICAL' ? 'CRITICAL finding requires human review before auto-fix' : undefined,
      confidence: 'HIGH' as Confidence,
      detected_by: 'semgrep' as DetectedBy,
      false_positive_likelihood: 'LOW' as Confidence,
    };
  }
}
