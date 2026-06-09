import crypto from 'crypto';
import { Confidence, SecurityFinding, SemgrepFinding } from '../../types';

interface FindingSignal {
  ruleId: string;
  severity: string;
  category: string;
  message: string;
  file: string;
  lineStart: number;
  confidence: Confidence;
  signals: number;
  weightedScore: number;
}

const STRONG_SIGNAL_PATTERNS: Array<{ pattern: RegExp; weight: number }> = [
  { pattern: /req\.body/i, weight: 5 },
  { pattern: /req\.query/i, weight: 5 },
  { pattern: /req\.params/i, weight: 5 },
  { pattern: /\$_GET/i, weight: 5 },
  { pattern: /\$_POST/i, weight: 5 },
  { pattern: /\$_REQUEST/i, weight: 5 },
  { pattern: /request\.GET/i, weight: 5 },
  { pattern: /user.?input/i, weight: 4 },
  { pattern: /req\.headers/i, weight: 3 },
  { pattern: /req\.cookies/i, weight: 3 },
];

const WEAK_SIGNAL_PATTERNS: Array<{ pattern: RegExp; weight: number }> = [
  { pattern: /sanitize/i, weight: -4 },
  { pattern: /validate/i, weight: -3 },
  { pattern: /escape/i, weight: -3 },
  { pattern: /DOMPurify/i, weight: -5 },
  { pattern: /htmlspecialchars/i, weight: -4 },
  { pattern: /parameteriz/i, weight: -5 },
  { pattern: /prepared.?statement/i, weight: -5 },
  { pattern: /import.*\.test\./i, weight: -3 },
  { pattern: /\.spec\./i, weight: -2 },
  { pattern: /test\(/i, weight: -2 },
  { pattern: /describe\(/i, weight: -2 },
];

const CRITICAL_RULE_IDS = new Set([
  'sql-injection',
  'command-injection',
  'eval-user-input',
  'jwt-algorithm-none-allowed',
  'jwt-rs256-hs256-confusion',
  'hardcoded-credentials',
  'java-deserialization',
  'python-insecure-deserialization',
  'php-eval-user-input',
]);

const HIGH_RULE_IDS = new Set([
  'password-hashed-with-md5',
  'password-hashed-with-sha1',
  'password-stored-plaintext',
  'hardcoded-jwt-secret',
  'hardcoded-api-key',
  'hardcoded-db-credentials',
  'ssrf-user-controlled-url',
  'missing-auth',
  'php-sql-injection-concat',
  'go-sql-injection-concat',
  'java-sql-injection-concat',
  'python-sql-injection-string-concat',
]);

export function computeConfidenceScore(
  finding: SemgrepFinding,
  codeContext: string,
): Confidence {
  let signals = 0;

  // Check strong signals (confirms vulnerability)
  for (const { pattern, weight } of STRONG_SIGNAL_PATTERNS) {
    if (pattern.test(codeContext)) signals += weight;
  }

  // Check weak signals (suggests mitigation)
  for (const { pattern, weight } of WEAK_SIGNAL_PATTERNS) {
    if (pattern.test(codeContext)) signals += weight;
  }

  // Rule complexity bonus
  const ruleId = finding.rule_id.toLowerCase();
  if (CRITICAL_RULE_IDS.has(ruleId)) signals += 3;
  if (HIGH_RULE_IDS.has(ruleId)) signals += 1;

  // Severity from Semgrep
  if (finding.severity === 'ERROR') signals += 2;

  if (signals >= 7) return 'HIGH';
  if (signals >= 3) return 'MEDIUM';
  return 'LOW';
}

export function scoreFindings(findings: SecurityFinding[]): SecurityFinding[] {
  return findings.map((f) => {
    let score = 0;

    const sevScores: Record<string, number> = {
      CRITICAL: 100,
      HIGH: 80,
      MEDIUM: 50,
      LOW: 20,
      INFO: 5,
    };
    score = sevScores[f.severity] || 0;

    const confMultiplier: Record<string, number> = {
      HIGH: 1.0,
      MEDIUM: 0.7,
      LOW: 0.3,
    };
    score = Math.round(score * (confMultiplier[f.confidence] || 0.5));

    return { ...f, id: f.id + `-score-${score}` };
  });
}

export function prioritizeFindings(findings: SecurityFinding[]): SecurityFinding[] {
  const scored = scoreFindings(findings);

  return [...scored].sort((a, b) => {
    const aScore = parseInt(a.id.split('-score-').pop() || '0', 10);
    const bScore = parseInt(b.id.split('-score-').pop() || '0', 10);
    return bScore - aScore;
  }).map((f) => {
    f.id = f.id.replace(/-score-\d+$/, '');
    return f;
  });
}

export function generateFindingId(finding: SecurityFinding): string {
  const fingerprint = [
    finding.rule_id,
    finding.file,
    finding.line_start,
    finding.line_end,
    finding.category,
  ].join(':');

  return crypto.createHash('sha256').update(fingerprint).digest('hex').substring(0, 12);
}

export function classifyOwaspCategory(ruleId: string, cweId: string): string {
  const owaspCweMap: Record<string, string> = {
    'CWE-89': 'A03_INJECTION',
    'CWE-78': 'A03_INJECTION',
    'CWE-79': 'A03_INJECTION',
    'CWE-94': 'A03_INJECTION',
    'CWE-98': 'A03_INJECTION',
    'CWE-918': 'A10_SSRF',
    'CWE-327': 'A02_CRYPTOGRAPHIC_FAILURES',
    'CWE-330': 'A02_CRYPTOGRAPHIC_FAILURES',
    'CWE-312': 'A02_CRYPTOGRAPHIC_FAILURES',
    'CWE-319': 'A02_CRYPTOGRAPHIC_FAILURES',
    'CWE-798': 'A02_CRYPTOGRAPHIC_FAILURES',
    'CWE-287': 'A07_AUTH_SESSION_FAILURES',
    'CWE-306': 'A01_BROKEN_ACCESS_CONTROL',
    'CWE-352': 'A01_BROKEN_ACCESS_CONTROL',
    'CWE-639': 'A01_BROKEN_ACCESS_CONTROL',
    'CWE-22': 'A01_BROKEN_ACCESS_CONTROL',
    'CWE-209': 'A05_SECURITY_MISCONFIGURATION',
    'CWE-693': 'A05_SECURITY_MISCONFIGURATION',
    'CWE-614': 'A05_SECURITY_MISCONFIGURATION',
    'CWE-489': 'A05_SECURITY_MISCONFIGURATION',
    'CWE-532': 'A09_LOGGING_MONITORING_FAILURES',
    'CWE-502': 'A08_SOFTWARE_INTEGRITY_FAILURES',
    'CWE-200': 'A05_SECURITY_MISCONFIGURATION',
    'CWE-601': 'A01_BROKEN_ACCESS_CONTROL',
    'CWE-307': 'A07_AUTH_SESSION_FAILURES',
    'CWE-208': 'A07_AUTH_SESSION_FAILURES',
    'CWE-20': 'A03_INJECTION',
    'CWE-613': 'A07_AUTH_SESSION_FAILURES',
  };

  if (owaspCweMap[cweId]) return owaspCweMap[cweId];

  const lower = ruleId.toLowerCase();
  if (lower.includes('brok') || lower.includes('access') || lower.includes('idor') || lower.includes('forbid')) return 'A01_BROKEN_ACCESS_CONTROL';
  if (lower.includes('crypto') || lower.includes('hash') || lower.includes('cipher')) return 'A02_CRYPTOGRAPHIC_FAILURES';
  if (lower.includes('inject') || lower.includes('xss') || lower.includes('eval')) return 'A03_INJECTION';
  if (lower.includes('design') || lower.includes('jwt') || lower.includes('alg')) return 'A04_INSECURE_DESIGN';
  if (lower.includes('config') || lower.includes('misconfig') || lower.includes('error') || lower.includes('header')) return 'A05_SECURITY_MISCONFIGURATION';
  if (lower.includes('component') || lower.includes('dep')) return 'A06_VULNERABLE_COMPONENTS';
  if (lower.includes('auth') || lower.includes('session') || lower.includes('login')) return 'A07_AUTH_SESSION_FAILURES';
  if (lower.includes('integrity') || lower.includes('serial')) return 'A08_SOFTWARE_INTEGRITY_FAILURES';
  if (lower.includes('log') || lower.includes('monitor')) return 'A09_LOGGING_MONITORING_FAILURES';
  if (lower.includes('ssrf')) return 'A10_SSRF';

  return 'A03_INJECTION';
}
