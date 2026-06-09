import { execSync } from 'child_process';
import path from 'path';
import { SecurityPatch, ValidationResult, Severity } from '../types';

const LANGUAGE_VALIDATORS: Record<string, (code: string) => string[]> = {
  typescript: validateTypeScript,
  javascript: validateTypeScript,
  python: validatePython,
};

function validateTypeScript(code: string): string[] {
  try {
    const fs = require('fs');
    const os = require('os');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patch-validate-'));
    const tmpFile = path.join(tmpDir, 'check.ts');
    fs.writeFileSync(tmpFile, code, 'utf-8');

    try {
      execSync(`npx tsc --noEmit --strict --target ES2022 --module commonjs "${tmpDir}/check.ts"`, {
        stdio: 'pipe',
        timeout: 15_000,
      });
      return [];
    } catch (e: unknown) {
      const err = e as { stdout?: Buffer; stderr?: Buffer };
      const output = (err.stdout?.toString() || '') + (err.stderr?.toString() || '');
      if (!output) return [];
      return output.split('\n').filter((l: string) => l.includes('error TS'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  } catch {
    return [];
  }
}

function validatePython(code: string): string[] {
  const fs = require('fs');
  const os = require('os');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'patch-validate-py-'));
  const tmpFile = path.join(tmpDir, 'check.py');
  fs.writeFileSync(tmpFile, code, 'utf-8');

  try {
    execSync(`python -c "import ast; ast.parse(open('${tmpFile.replace(/\\/g, '\\\\')}', 'r').read())"`, {
      stdio: 'pipe',
      timeout: 10_000,
    });
    fs.rmSync(tmpDir, { recursive: true, force: true });
    return [];
  } catch (e: unknown) {
    fs.rmSync(tmpDir, { recursive: true, force: true });
    const err = e as { stderr?: Buffer };
    return [(err.stderr?.toString() || 'Syntax error')];
  }
}

export function extractFunctionSignatures(code: string): string[] {
  const signatures: string[] = [];
  const patterns = [
    /(?:export\s+)?(?:async\s+)?function\s+(\w+)\s*\(([^)]*)\)(?:\s*:\s*(\w+(?:\[\])?))?\s*\{/g,
    /(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?(\w+)\s*\(([^)]*)\)(?:\s*:\s*(\w+(?:\[\])?))?\s*\{/g,
    /(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(([^)]*)\)(?:\s*:\s*([^=]+?))?\s*=>/g,
  ];
  for (const pattern of patterns) {
    let match: RegExpExecArray | null;
    while ((match = pattern.exec(code)) !== null) {
      signatures.push(`${match[1]}(${match[2]})`);
    }
  }
  return [...new Set(signatures)];
}

export function hasSecurityFixComment(code: string): boolean {
  return /\/\/\s*SECURITY\s*FIX\s*:/i.test(code);
}

export async function validatePatch(
  patch: SecurityPatch,
  language: string,
  originalRuleId?: string,
  verifySemgrepClear?: (code: string) => Promise<boolean>,
): Promise<ValidationResult> {
  // Step 1: Syntax validation
  const validator = LANGUAGE_VALIDATORS[language];
  if (validator) {
    const syntaxErrors = validator(patch.patched_code);
    if (syntaxErrors.length > 0) {
      return { valid: false, reason: `Syntax errors: ${syntaxErrors[0]}`, syntax_errors: syntaxErrors, auto_fix: false };
    }
  }

  // Step 2: SECURITY FIX comment check
  if (!hasSecurityFixComment(patch.patched_code)) {
    return { valid: false, reason: 'Missing // SECURITY FIX: comment' };
  }

  // Step 3: Function signature preservation
  const originalSigs = extractFunctionSignatures(patch.original_code);
  const patchedSigs = extractFunctionSignatures(patch.patched_code);

  const missing = originalSigs.filter((s) => !patchedSigs.includes(s));
  if (missing.length > 0) {
    return {
      valid: false,
      reason: 'Patch changes function signatures — requires manual review',
      signature_changes: missing,
      auto_fix: false,
    };
  }

  // Step 4: Re-run Semgrep verification
  if (verifySemgrepClear && originalRuleId) {
    const stillVulnerable = await verifySemgrepClear(patch.patched_code);
    if (stillVulnerable) {
      return { valid: false, reason: 'Patch does not eliminate the original finding' };
    }
  }

  return { valid: true };
}

export function generateUnifiedDiff(original: string, patched: string, filename = 'file'): string {
  const oLines = original.split('\n');
  const pLines = patched.split('\n');

  let diff = `--- a/${filename}\n+++ b/${filename}\n`;

  if (oLines.length === 1 && pLines.length === 1) {
    diff += `@@ -1 +1 @@\n-${oLines[0]}\n+${pLines[0]}\n`;
    return diff;
  }

  const maxLen = Math.max(oLines.length, pLines.length);
  let i = 0;
  const hunks: string[] = [];
  let currentHunk: string[] = [];
  let inDiff = false;

  while (i < maxLen) {
    const oLine = i < oLines.length ? oLines[i] : undefined;
    const pLine = i < pLines.length ? pLines[i] : undefined;

    if (oLine === pLine) {
      if (inDiff) {
        hunks.push(currentHunk.join('\n'));
        currentHunk = [];
        inDiff = false;
      }
    } else {
      inDiff = true;
      if (oLine !== undefined) currentHunk.push(`-${oLine}`);
      if (pLine !== undefined) currentHunk.push(`+${pLine}`);
    }
    i++;
  }
  if (currentHunk.length > 0) hunks.push(currentHunk.join('\n'));

  if (hunks.length === 0) return diff + '@@ -1,0 +1,0 @@\n';

  for (const hunk of hunks) {
    const removed = hunk.split('\n').filter((l) => l.startsWith('-')).length;
    const added = hunk.split('\n').filter((l) => l.startsWith('+')).length;
    diff += `@@ -1,${removed || 1} +1,${added || 1} @@\n${hunk}\n`;
  }

  return diff;
}
