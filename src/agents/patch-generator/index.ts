import { LLMClient } from '../../tools/llm-client';
import { SecurityFinding, SecurityPatch, PatchGenerationResult, Confidence } from '../../types';
import { extractAnalysisContextFromContent, buildAnalysisPrompt } from '../context-extractor';
import { maskSecrets } from '../secret-masker';
import { validatePatch, generateUnifiedDiff } from '../../tools/patch-validator';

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

const PATCH_SYSTEM_PROMPT = `You are a security engineer generating minimal patches to fix vulnerabilities.

Rules:
1. Fix ONLY the security vulnerability — do NOT refactor, rename, or improve code style
2. Preserve the EXACT business logic
3. Add a comment: // SECURITY FIX: [brief explanation]
4. Do NOT change function signatures, API contracts, or variable names
5. Only change the lines that are necessary to fix the vulnerability

If fixing this vulnerability REQUIRES changing business logic, respond with:
{"requires_manual_review": true, "reason": "explanation"}

Otherwise respond with:
{"requires_manual_review": false, "patched_code": "the complete patched code block", "explanation": "brief summary of changes"}`;

const PATCH_TEMPLATES: Record<string, (original: string, finding: SecurityFinding) => string> = {
  'sql-injection-string-concat': (code: string) => {
    return code
      .replace(
        /db\.(query|execute)\s*\(\s*`([^`]*)\$\{([^}]+)\}([^`]*)`\s*\)/g,
        (_, method: string, before: string, variable: string, after: string) => {
          const query = before + '?' + after;
          const cleanQuery = query.replace(/\s+/g, ' ').trim();
          const cleanVar = variable.trim();
          return `// SECURITY FIX: Parameterized query prevents SQL injection\ndb.${method}('${cleanQuery}', [${cleanVar}])`;
        },
      )
      .replace(
        /db\.(query|execute)\s*\(\s*["']([^"']*)\s*['"]\s*\+\s*([^)]+)\s*\)/g,
        (_, method: string, query: string, variable: string) => {
          const cleanQuery = query.replace(/\s+/g, ' ').trim();
          const cleanVar = variable.trim();
          return `// SECURITY FIX: Parameterized query prevents SQL injection\ndb.${method}('${cleanQuery}', [${cleanVar}])`;
        },
      );
  },

  'password-hashed-with-md5': (code: string) => {
    if (!code.includes('import bcrypt') && !code.includes('require("bcrypt")')) {
      code = `// SECURITY FIX: bcrypt for secure password hashing\nimport bcrypt from 'bcrypt';\n` + code;
    }
    return code
      .replace(/md5\s*\(\s*(\w+)\s*\)/g, 'await bcrypt.hash($1, 12) /* SECURITY FIX: bcrypt with cost factor 12 replaces insecure MD5 */')
      .replace(/crypto\.createHash\(['"]md5['"]\)\.update\((\w+)\)\.digest\(/g, '(await bcrypt.hash($1, 12))');
  },

  'error-stack-exposed': (code: string) => {
    return code
      .replace(
        /res\.(?:json|send)\s*\(\s*\{\s*error:\s*(?:[^}]*?stack[^}]*?)\s*\}\s*\)/g,
        "// SECURITY FIX: Generic error message prevents stack trace exposure\nres.status(500).json({ error: 'Internal server error' })",
      )
      .replace(
        /res\.(?:json|send)\s*\(\s*(\w+)\.stack\s*\)/g,
        "// SECURITY FIX: Generic error message prevents stack trace exposure\nres.status(500).json({ error: 'Internal server error' })\n// Original error logged: $$1.stack",
      );
  },

  'jwt-no-expiry': (code: string) => {
    return code.replace(
      /jwt\.sign\s*\(([^,]+),\s*([^,)]+)\)/g,
      "// SECURITY FIX: JWT tokens expire after 15 minutes\njwt.sign($1, $2, { expiresIn: '15m' })",
    );
  },

  'cors-wildcard': (code: string) => {
    return code
      .replace(
        /cors\s*\(\s*\{\s*origin:\s*['"]\*['"]\s*\}\s*\)/g,
        "// SECURITY FIX: CORS restricted to allowlist\ncors({ origin: process.env.ALLOWED_ORIGINS?.split(',') ?? [] })",
      )
      .replace(
        /res\.setHeader\s*\(\s*['"]Access-Control-Allow-Origin['"],\s*['"]\*['"]\s*\)/g,
        "// SECURITY FIX: CORS restricted to allowlist\nres.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGINS?.split(',')[0] ?? '')",
      );
  },

  'math-random-security': (code: string) => {
    if (!code.includes('import crypto') && !code.includes('require("crypto")')) {
      code = `// SECURITY FIX: Node.js crypto for secure random generation\nimport crypto from 'crypto';\n` + code;
    }
    return code.replace(
      /Math\.random\(\)/g,
      'crypto.randomUUID() /* SECURITY FIX: crypto.randomUUID() is cryptographically secure */',
    );
  },

  'command-injection-exec': (code: string) => {
    return code
      .replace(
        /exec\s*\(\s*`([^`]*)\$\{([^}]+)\}([^`]*)`\s*,/g,
        (_, before: string, variable: string, after: string) => {
          const cmd = (before + after).trim();
          return `// SECURITY FIX: Use execFile with argument array to prevent command injection\nexecFile('${cmd}', [${variable.trim()}],`;
        },
      )
      .replace(
        /execSync\s*\(\s*`([^`]*)\$\{([^}]+)\}([^`]*)`\s*\)/g,
        (_, before: string, variable: string, after: string) => {
          const cmd = (before + after).trim();
          return `// SECURITY FIX: Use execFileSync with argument array to prevent command injection\nexecFileSync('${cmd}', [${variable.trim()}])`;
        },
      );
  },
};

function findTemplatePatch(finding: SecurityFinding, originalCode: string): string | null {
  for (const [key, fn] of Object.entries(PATCH_TEMPLATES)) {
    if (finding.rule_id.includes(key) || finding.message.toLowerCase().includes(key.replace(/-/g, ' '))) {
      try {
        return fn(originalCode, finding);
      } catch {
        continue;
      }
    }
  }
  return null;
}

export class PatchGenerator {
  private client: LLMClient;

  constructor(client: LLMClient) {
    this.client = client;
  }

  async generatePatch(
    finding: SecurityFinding,
    fileContent: string,
    language?: string,
  ): Promise<PatchGenerationResult> {
    const originalCode = extractVulnerableSection(fileContent, finding);

    // Try template patch first
    const templatePatch = findTemplatePatch(finding, originalCode);
    if (templatePatch) {
      const diff = generateUnifiedDiff(originalCode, templatePatch, finding.file);
      return {
        success: true,
        patch: {
          original_code: originalCode,
          patched_code: templatePatch,
          diff,
          changes_summary: 'Template-based patch applied',
          safe_to_auto_apply: finding.severity === 'MEDIUM',
          confidence: 'HIGH',
        },
      };
    }

    // Fall back to LLM patch generation
    if (!this.client.isConfigured()) {
      return {
        success: false,
        error: 'LLM not configured and no template patch available',
        requires_manual_review: true,
        manual_review_reason: 'No automatic patch available — requires LLM or manual fix',
      };
    }

    return this.generateLLMPatch(finding, originalCode, language);
  }

  private async generateLLMPatch(
    finding: SecurityFinding,
    originalCode: string,
    language?: string,
  ): Promise<PatchGenerationResult> {
    const { masked: maskedCode } = maskSecrets(originalCode);

    const userPrompt = `Vulnerability to fix:
- Type: ${finding.category}
- CWE: ${finding.cwe_id}
- Rule: ${finding.rule_id}
- Severity: ${finding.severity}
- Description: ${finding.message}

Original vulnerable code:
\`\`\`${language || 'typescript'}
${maskedCode}
\`\`\`

Generate a minimal patch that fixes ONLY the security vulnerability. Respond with JSON.`;

    try {
      const response = await this.client.analyzeWithContext(
        PATCH_SYSTEM_PROMPT,
        userPrompt,
        { temperature: 0.1, maxTokens: 4096 },
      );

      const parsed = tryParseJSON(response);
      if (!parsed) {
        return {
          success: false,
          error: 'Failed to parse LLM response',
          requires_manual_review: true,
          manual_review_reason: 'LLM response could not be parsed — manual fix required',
        };
      }

      if (parsed.requires_manual_review) {
        return {
          success: false,
          requires_manual_review: true,
          manual_review_reason: parsed.reason as string || 'LLM determined this requires manual review',
        };
      }

      const patchedCode = parsed.patched_code as string;
      if (!patchedCode) {
        return {
          success: false,
          error: 'No patched code in LLM response',
          requires_manual_review: true,
          manual_review_reason: 'LLM did not produce a patch',
        };
      }

      const diff = generateUnifiedDiff(originalCode, patchedCode, finding.file);

      return {
        success: true,
        patch: {
          original_code: originalCode,
          patched_code: patchedCode,
          diff,
          changes_summary: (parsed.explanation || 'LLM-generated security fix') as string,
          safe_to_auto_apply: finding.severity === 'MEDIUM',
          confidence: 'MEDIUM' as Confidence,
        },
      };
    } catch (err) {
      return {
        success: false,
        error: `LLM patch generation failed: ${err instanceof Error ? err.message : 'unknown error'}`,
        requires_manual_review: true,
        manual_review_reason: 'LLM patch generation failed — manual fix required',
      };
    }
  }
}

export function extractVulnerableSection(
  content: string,
  finding: SecurityFinding,
  contextLines = 5,
): string {
  const lines = content.split('\n');
  const start = Math.max(0, finding.line_start - 1 - contextLines);
  const end = Math.min(lines.length, finding.line_end + contextLines);
  return lines.slice(start, end).join('\n');
}
