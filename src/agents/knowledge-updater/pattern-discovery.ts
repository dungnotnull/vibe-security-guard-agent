import fs from 'fs';
import path from 'path';
import { SecurityFinding, OwaspCategory } from '../../types';

interface PatternCandidate {
  id: string;
  language: string;
  severity: string;
  pattern: string;
  message: string;
  cwe: string;
  owasp: string;
  confidence: string;
  source_finding_id: string;
}

interface PatternTemplate {
  idPrefix: string;
  template: (candidate: PatternCandidate) => string;
}

const PATTERN_GENERATORS: Record<string, PatternTemplate> = {
  'function-call': {
    idPrefix: 'discovered-dangerous-call',
    template: (c: PatternCandidate) => `  - id: ${c.id}
    languages: [${c.language}]
    severity: ${c.severity.toUpperCase()}
    message: >
      ${c.message}
    metadata:
      cwe: ${c.cwe}
      owasp: ${c.owasp}
      discovered: true
    patterns:
      - pattern: |
          ${c.pattern}`,
  },
  'string-concat': {
    idPrefix: 'discovered-string-concat',
    template: (c: PatternCandidate) => `  - id: ${c.id}
    languages: [${c.language}]
    severity: ${c.severity.toUpperCase()}
    message: >
      ${c.message}
    metadata:
      cwe: ${c.cwe}
      owasp: ${c.owasp}
      discovered: true
    patterns:
      - pattern-either:
          - pattern: |
              ${c.pattern}`,
  },
  'import-check': {
    idPrefix: 'discovered-insecure-import',
    template: (c: PatternCandidate) => `  - id: ${c.id}
    languages: [${c.language}]
    severity: ${c.severity.toUpperCase()}
    message: >
      ${c.message}
    metadata:
      cwe: ${c.cwe}
      owasp: ${c.owasp}
      discovered: true
    patterns:
      - pattern: |
          ${c.pattern}
      - pattern-not: |
          ${c.pattern.replace('...', 'sanitize(...)')}`,
  },
};

export function extractCandidatePattern(findings: SecurityFinding[]): PatternCandidate[] {
  const candidates: PatternCandidate[] = [];

  for (const finding of findings) {
    if (finding.detected_by !== 'llm') continue;
    if (finding.confidence === 'LOW') continue;
    if (!finding.vulnerable_code) continue;

    const code = finding.vulnerable_code;
    const patternType = classifyPatternType(code, finding.category);

    const candidate: PatternCandidate = {
      id: `discovered-${sanitizeRuleId(finding.rule_id)}-${Date.now().toString(36)}`,
      language: detectLanguage(finding.file),
      severity: finding.severity.toLowerCase(),
      pattern: extractSemgrepPattern(code, patternType),
      message: finding.message,
      cwe: finding.cwe_id,
      owasp: mapCategoryToOwasp(finding.category),
      confidence: finding.confidence,
      source_finding_id: finding.id,
    };

    if (candidate.pattern.length > 10 && candidate.pattern.length < 500) {
      candidates.push(candidate);
    }
  }

  return candidates;
}

function classifyPatternType(code: string, category: OwaspCategory): string {
  if (code.includes('(') && (code.includes('+') || code.includes('`'))) return 'function-call';
  if (code.includes('+') && (code.includes('"') || code.includes("'"))) return 'string-concat';
  if (code.startsWith('import ') || code.startsWith('require(')) return 'import-check';
  return 'function-call';
}

function detectLanguage(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase();
  const langMap: Record<string, string> = {
    '.ts': 'typescript',
    '.tsx': 'typescript',
    '.js': 'javascript',
    '.jsx': 'javascript',
    '.py': 'python',
    '.go': 'go',
    '.java': 'java',
    '.php': 'php',
  };
  return langMap[ext] || 'javascript';
}

function extractSemgrepPattern(code: string, patternType: string): string {
  const lines = code.split('\n');
  const patternLines: string[] = [];

  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith('//') || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('import ') || trimmed.startsWith('require(')) continue;

    // Replace specific variables/values with metavariables
    let pattern = trimmed
      .replace(/req\.body\.(\w+)/g, '$REQ.body.$FIELD')
      .replace(/req\.query\.(\w+)/g, '$REQ.query.$FIELD')
      .replace(/req\.params\.(\w+)/g, '$REQ.params.$FIELD')
      .replace(/\$\w+/g, '$VAR')
      .replace(/(['"])([^'"]{8,})\1/g, '$1...$1')
      .replace(/\{\s*\w+\s*\}/g, '$VAR');

    patternLines.push(pattern);
  }

  return patternLines.join('\n');
}

function mapCategoryToOwasp(category: OwaspCategory): string {
  const map: Record<OwaspCategory, string> = {
    A01_BROKEN_ACCESS_CONTROL: 'A01_2021',
    A02_CRYPTOGRAPHIC_FAILURES: 'A02_2021',
    A03_INJECTION: 'A03_2021',
    A04_INSECURE_DESIGN: 'A04_2021',
    A05_SECURITY_MISCONFIGURATION: 'A05_2021',
    A06_VULNERABLE_COMPONENTS: 'A06_2021',
    A07_AUTH_SESSION_FAILURES: 'A07_2021',
    A08_SOFTWARE_INTEGRITY_FAILURES: 'A08_2021',
    A09_LOGGING_MONITORING_FAILURES: 'A09_2021',
    A10_SSRF: 'A10_2021',
  };
  return map[category] || 'A03_2021';
}

function sanitizeRuleId(id: string): string {
  return id.toLowerCase().replace(/[^a-z0-9-]/g, '-').replace(/-+/g, '-').substring(0, 60);
}

export function generateDiscoveredRuleYAML(candidates: PatternCandidate[]): string {
  if (candidates.length === 0) return '';

  let yaml = `# Auto-generated from LLM-discovered patterns
# Generated: ${new Date().toISOString()}
# Total patterns: ${candidates.length}
# REVIEW BEFORE PROMOTING TO MAIN RULE LIBRARY

rules:
`;

  for (const candidate of candidates) {
    const generator = PATTERN_GENERATORS[classifyPatternType('', candidate.owasp as OwaspCategory)];
    const templateFn = generator?.template || PATTERN_GENERATORS['function-call'].template;
    yaml += templateFn(candidate) + '\n\n';
  }

  return yaml;
}

export async function saveDiscoveredRules(
  candidates: PatternCandidate[],
  outputDir?: string,
): Promise<string | null> {
  if (candidates.length === 0) return null;

  const dir = outputDir || path.resolve(process.cwd(), 'src', 'rules', 'semgrep', 'discovered');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const yaml = generateDiscoveredRuleYAML(candidates);
  const timestamp = new Date().toISOString().split('T')[0].replace(/-/g, '');
  const filePath = path.join(dir, `discovered-${timestamp}.yml`);

  fs.writeFileSync(filePath, yaml, 'utf-8');
  return filePath;
}
