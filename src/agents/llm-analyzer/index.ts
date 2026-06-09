import { LLMClient } from '../../tools/llm-client';
import { SecurityFinding, SemgrepFinding, VerificationResult, Confidence } from '../../types';
import { extractAnalysisContext, buildAnalysisPrompt } from '../context-extractor';
import { maskSecrets } from '../secret-masker';

const HIGH_RISK_FILE_PATTERNS = [
  /auth/, /login/, /password/, /token/, /jwt/,
  /api\//, /routes?\//, /controllers?\//,
  /database/, /db/, /query/, /repository/,
];

export function shouldEscalateToLLM(finding: SemgrepFinding): boolean {
  if (finding.severity !== 'ERROR' && finding.severity !== 'WARNING') return false;
  if (finding.severity === 'ERROR') return true;
  return HIGH_RISK_FILE_PATTERNS.some((p) => p.test(finding.file));
}

function tryParseJSON(text: string): Record<string, unknown> | null {
  try {
    const trimmed = text.trim();
    const start = trimmed.indexOf('{');
    const end = trimmed.lastIndexOf('}');
    if (start >= 0 && end > start) {
      return JSON.parse(trimmed.slice(start, end + 1)) as Record<string, unknown>;
    }
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

const VERIFICATION_SYSTEM_PROMPT = `You are a senior Application Security Engineer. Your job is to verify whether a Semgrep finding is a real vulnerability or a false positive. Be precise and skeptical — never confirm a vulnerability without being able to describe a concrete attack chain.

Output ONLY valid JSON with this structure:
{"is_real_vulnerability": boolean, "confidence": "HIGH"|"MEDIUM"|"LOW", "reasoning": "short explanation", "exploitation_scenario": "how would an attacker exploit this? Only fill if is_real_vulnerability is true", "false_positive_reason": "why is this a false positive? Only fill if is_real_vulnerability is false"}`;

const DEEP_ANALYSIS_SYSTEM_PROMPT = `You are a senior AppSec engineer performing a deep security analysis of code. Find vulnerabilities that pattern-based scanners might miss: business logic flaws, race conditions, cryptographic misuse, authorization bypasses, and semantic-level vulnerabilities.

For each REAL vulnerability found, output:
- type: vulnerability category
- severity: CRITICAL|HIGH|MEDIUM|LOW
- cwe_id: CWE identifier
- owasp_category: A01 through A10
- lines: affected line numbers
- description: what the vulnerability is
- exploitation_scenario: concrete attack chain
- fix_suggestion: how to fix it

Only report vulnerabilities with a concrete, explainable attack vector. Do not report code style issues or "possible" issues.`;

export class LLMAnalyzer {
  private client: LLMClient;

  constructor(client: LLMClient) {
    this.client = client;
  }

  async verifyFinding(
    finding: SemgrepFinding,
    fileContent: string,
  ): Promise<VerificationResult> {
    if (!this.client.isConfigured()) {
      return {
        is_real_vulnerability: true,
        confidence: 'MEDIUM',
        reasoning: 'LLM not configured — treating Semgrep finding as real (conservative default)',
        exploitation_scenario: 'Unable to verify without LLM',
      };
    }

    const context = extractAnalysisContext(finding.file, finding.line_start);
    const promptBase = buildAnalysisPrompt(context);

    const { masked: maskedCode } = maskSecrets(context.function_code);

    const userPrompt = `Semgrep flagged this code with rule "${finding.rule_id}" (severity: ${finding.severity}):

The finding message: ${finding.message}

Code context:
${promptBase.replace(context.function_code, maskedCode)}

Semgrep flagged this line: ${finding.vulnerable_code}

Question: Is this actually a security vulnerability, or is it a false positive?

Consider:
1. Is the flagged input actually user-controlled, or is it a trusted internal value?
2. Is there sanitization/validation happening before the flagged operation that neutralizes the risk?
3. What would an actual attacker need to do to exploit this?

Respond with JSON.`;

    try {
      const response = await this.client.analyzeWithContext(
        VERIFICATION_SYSTEM_PROMPT,
        userPrompt,
        { temperature: 0.1 },
      );
      const parsed = tryParseJSON(response);

      if (parsed) {
        return {
          is_real_vulnerability: !!(parsed.is_real_vulnerability ?? true),
          confidence: (parsed.confidence || 'MEDIUM') as Confidence,
          reasoning: (parsed.reasoning || '') as string,
          exploitation_scenario: (parsed.exploitation_scenario || '') as string,
          false_positive_reason: (parsed.false_positive_reason || '') as string,
        };
      }

      return {
        is_real_vulnerability: true,
        confidence: 'LOW',
        reasoning: 'LLM response could not be parsed — treating as potential vulnerability',
        exploitation_scenario: response.substring(0, 500),
      };
    } catch (err) {
      return {
        is_real_vulnerability: true,
        confidence: 'LOW',
        reasoning: `LLM verification failed: ${err instanceof Error ? err.message : 'unknown error'}`,
        exploitation_scenario: 'Verification failed — assume vulnerability is real',
      };
    }
  }

  async deepAnalyze(
    filePath: string,
    fileContent: string,
  ): Promise<SecurityFinding[]> {
    if (!this.client.isConfigured()) return [];

    const context = extractAnalysisContext(filePath, 1);
    const { masked } = maskSecrets(fileContent);
    const userPrompt = `Analyze this file for security vulnerabilities:

File: ${filePath}
Language: ${context.language}

Code:
\`\`\`
${masked}
\`\`\`

Find vulnerabilities that pattern-based scanners might miss. Output as JSON array.`;

    try {
      const response = await this.client.analyzeWithContext(
        DEEP_ANALYSIS_SYSTEM_PROMPT,
        userPrompt,
        { temperature: 0.2, maxTokens: 8192 },
      );

      const parsed = tryParseJSON(response);
      if (!parsed || !Array.isArray(parsed)) return [];

      const findings: SecurityFinding[] = [];
      for (const raw of parsed) {
        const r = raw as Record<string, unknown>;
        findings.push({
          id: `LLM-${r.cwe_id || 'UNKNOWN'}-${Date.now()}-${Math.random().toString(36).substring(2, 8)}`,
          rule_id: `llm-detected-${r.type || 'unknown'}`,
          file: filePath,
          line_start: (r.lines as number) || 1,
          line_end: (r.lines as number) || 1,
          severity: (r.severity as string || 'MEDIUM').toUpperCase() as SecurityFinding['severity'],
          category: (r.owasp_category || 'A03_INJECTION') as SecurityFinding['category'],
          cwe_id: (r.cwe_id || 'CWE-unknown') as string,
          vulnerable_code: '',
          message: (r.description || 'LLM-detected vulnerability') as string,
          explanation_vi: {
            risk: (r.description || '') as string,
            attack_scenario: (r.exploitation_scenario || '') as string,
            fix_rationale: (r.fix_suggestion || '') as string,
          },
          requires_manual_review: true,
          confidence: 'MEDIUM',
          detected_by: 'llm',
          false_positive_likelihood: 'MEDIUM',
        });
      }
      return findings;
    } catch {
      return [];
    }
  }
}
