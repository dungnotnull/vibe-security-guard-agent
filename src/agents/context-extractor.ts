import fs from 'fs';
import path from 'path';
import { SecurityFinding, SemgrepFinding } from '../types';

export interface AnalysisContext {
  imports: string;
  function_code: string;
  route_context: string;
  vulnerable_line: number;
  language: string;
  file_path: string;
}

function findFunctionStart(lines: string[], vulnerableLine: number): number {
  let depth = 0;
  for (let i = vulnerableLine - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (line.includes('{') && !line.includes('}')) depth--;
    if (line.includes('}') && !line.includes('{')) depth++;
    if (depth < 0) return i;
  }
  return Math.max(0, vulnerableLine - 30);
}

function findFunctionEnd(lines: string[], start: number): number {
  let depth = 1;
  for (let i = start; i < lines.length; i++) {
    const line = lines[i].trim();
    if (line.includes('{') && !line.includes('}')) depth++;
    if (line.includes('}') && !line.includes('{')) depth--;
    if (depth === 0) return i + 1;
  }
  return Math.min(lines.length, start + 50);
}

function extractImports(lines: string[], limit: number): string {
  return lines
    .slice(0, limit)
    .filter(
      (l) =>
        l.match(/^(import|require|const .* = require|from)/) ||
        l.trim().startsWith('//') ||
        l.trim().startsWith('/*'),
    )
    .join('\n');
}

function extractRouteContext(lines: string[], vulnerableLine: number): string {
  for (let i = vulnerableLine - 1; i >= Math.max(0, vulnerableLine - 50); i--) {
    const line = lines[i].trim();
    if (
      line.match(/(?:app|router)\.(?:get|post|put|delete|patch|all|use)\s*\(/) ||
      line.match(/@(?:Get|Post|Put|Delete|Patch)\s*\(/) ||
      line.match(/async\s+function\s+\w+\s*\(.*(?:req|request|ctx)/)
    ) {
      const end = Math.min(lines.length, i + 15);
      return lines.slice(i, end).join('\n');
    }
  }
  return 'No route context found';
}

export function extractAnalysisContext(
  filePath: string,
  vulnerableLine?: number,
  finding?: SemgrepFinding,
): AnalysisContext {
  const absPath = path.isAbsolute(filePath) ? filePath : path.resolve(process.cwd(), filePath);
  if (!fs.existsSync(absPath)) {
    return {
      imports: '',
      function_code: '',
      route_context: '',
      vulnerable_line: 0,
      language: 'unknown',
      file_path: filePath,
    };
  }

  const content = fs.readFileSync(absPath, 'utf-8');
  return extractAnalysisContextFromContent(
    content,
    filePath,
    vulnerableLine || finding?.line_start || 1,
  );
}

export function extractAnalysisContextFromContent(
  content: string,
  filePath: string,
  vulnerableLine: number,
): AnalysisContext {
  const lines = content.split('\n');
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
  const language = langMap[ext] || 'unknown';

  const imports = extractImports(lines, 30);
  const funcStart = findFunctionStart(lines, vulnerableLine);
  const funcEnd = findFunctionEnd(lines, funcStart);
  const function_code = lines.slice(funcStart, funcEnd).join('\n');
  const route_context = extractRouteContext(lines, vulnerableLine);

  return {
    imports,
    function_code,
    route_context,
    vulnerable_line: vulnerableLine,
    language,
    file_path: filePath,
  };
}

export function buildAnalysisPrompt(context: AnalysisContext): string {
  return `
Language: ${context.language}
File: ${context.file_path}
Vulnerable line: ${context.vulnerable_line}

ROUTE/MIDDLEWARE CONTEXT:
${context.route_context || 'Not found'}

IMPORTS:
${context.imports || 'None'}

FUNCTION CONTAINING VULNERABLE CODE:
${context.function_code}
`.trim();
}
