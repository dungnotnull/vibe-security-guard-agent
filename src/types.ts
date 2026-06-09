export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type OwaspCategory =
  | 'A01_BROKEN_ACCESS_CONTROL'
  | 'A02_CRYPTOGRAPHIC_FAILURES'
  | 'A03_INJECTION'
  | 'A04_INSECURE_DESIGN'
  | 'A05_SECURITY_MISCONFIGURATION'
  | 'A06_VULNERABLE_COMPONENTS'
  | 'A07_AUTH_SESSION_FAILURES'
  | 'A08_SOFTWARE_INTEGRITY_FAILURES'
  | 'A09_LOGGING_MONITORING_FAILURES'
  | 'A10_SSRF';

export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW';

export type DetectedBy = 'semgrep' | 'llm' | 'both';

export type ScanMode = 'fast' | 'full';

export type ExitCode = 0 | 1 | 2 | 3 | 4;

export interface SemgrepFindingRaw {
  check_id: string;
  path: string;
  start: { line: number; col: number; offset: number };
  end: { line: number; col: number; offset: number };
  extra: {
    message: string;
    severity: 'ERROR' | 'WARNING' | 'INFO';
    metadata: Record<string, unknown>;
    lines?: string;
    fix?: string;
    is_ignored?: boolean;
  };
}

export interface SemgrepFinding {
  rule_id: string;
  file: string;
  line_start: number;
  line_end: number;
  col_start: number;
  col_end: number;
  severity: 'ERROR' | 'WARNING' | 'INFO';
  message: string;
  vulnerable_code: string;
  metadata: Record<string, unknown>;
  fix_suggestion?: string;
}

export interface ExplanationVI {
  risk: string;
  attack_scenario: string;
  fix_rationale: string;
}

export interface SecurityPatch {
  original_code: string;
  patched_code: string;
  diff: string;
  changes_summary: string;
  safe_to_auto_apply: boolean;
  confidence: Confidence;
}

export interface SecurityFinding {
  id: string;
  rule_id: string;
  file: string;
  line_start: number;
  line_end: number;
  severity: Severity;
  category: OwaspCategory;
  cwe_id: string;
  vulnerable_code: string;
  message: string;
  explanation_vi: ExplanationVI;
  patch?: SecurityPatch;
  requires_manual_review: boolean;
  manual_review_reason?: string;
  confidence: Confidence;
  detected_by: DetectedBy;
  false_positive_likelihood: Confidence;
}

export interface VerificationResult {
  is_real_vulnerability: boolean;
  confidence: Confidence;
  reasoning: string;
  exploitation_scenario?: string;
  false_positive_reason?: string;
}

export interface PatchGenerationResult {
  success: boolean;
  patch?: SecurityPatch;
  requires_manual_review?: boolean;
  manual_review_reason?: string;
  error?: string;
}

export interface ScanResult {
  findings: SecurityFinding[];
  stats: ScanStats;
  exit_code: ExitCode;
}

export interface ScanStats {
  total_files: number;
  files_scanned: number;
  total_findings: number;
  by_severity: Record<Severity, number>;
  scan_duration_ms: number;
  llm_calls_made: number;
  errors: string[];
}

export interface ScanOptions {
  files?: string[];
  directory?: string;
  mode: ScanMode;
  fail_on: Severity[];
  rules_path?: string;
}

export interface FileClassification {
  path: string;
  language: string;
  should_scan: boolean;
  skip_reason?: string;
  priority: 'high' | 'normal' | 'low';
}

export interface LLMConfig {
  api_key?: string;
  model?: string;
  max_tokens?: number;
  temperature?: number;
  max_retries?: number;
}

export interface ValidationResult {
  valid: boolean;
  reason?: string;
  auto_fix?: boolean;
  syntax_errors?: string[];
  signature_changes?: string[];
}
