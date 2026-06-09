import { execSync } from 'child_process';
import { exec } from 'child_process';
import path from 'path';
import { FileClassification, SemgrepFinding, SecurityFinding, ScanMode } from '../types';

const SKIP_PATTERNS = [
  /node_modules/,
  /\.git\//,
  /\.semgrep/,
  /dist\//,
  /build\//,
  /\.next\//,
  /coverage\//,
  /__pycache__/,
  /\.venv\//,
];

const SKIP_EXTENSIONS = [
  '.lock', '.json', '.md', '.txt', '.log', '.svg',
  '.png', '.jpg', '.jpeg', '.gif', '.ico', '.woff',
  '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar',
  '.gz', '.mp4', '.mp3', '.webp', '.map',
];

const HIGH_PRIORITY_PATTERNS = [
  /auth/,
  /login/,
  /password/,
  /token/,
  /jwt/,
  /session/,
  /api\//,
  /routes?\//,
  /controllers?\//,
  /database/,
  /db/,
  /query/,
  /repository/,
  /middleware/,
  /config/,
  /\.env/,
];

const LANGUAGE_EXTENSIONS: Record<string, string> = {
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.py': 'python',
  '.go': 'go',
  '.java': 'java',
  '.php': 'php',
  '.sql': 'sql',
};

export function classifyFile(filePath: string): FileClassification {
  const relativePath = filePath.replace(/\\/g, '/');

  for (const pattern of SKIP_PATTERNS) {
    if (pattern.test(relativePath)) {
      return { path: relativePath, language: 'unknown', should_scan: false, skip_reason: 'skipped_pattern', priority: 'low' };
    }
  }

  const ext = path.extname(relativePath).toLowerCase();
  if (SKIP_EXTENSIONS.includes(ext)) {
    return { path: relativePath, language: 'unknown', should_scan: false, skip_reason: 'skipped_extension', priority: 'low' };
  }

  const language = LANGUAGE_EXTENSIONS[ext];
  if (!language) {
    return { path: relativePath, language: 'unknown', should_scan: false, skip_reason: 'unsupported_language', priority: 'low' };
  }

  let priority: 'high' | 'normal' | 'low' = 'normal';
  for (const pattern of HIGH_PRIORITY_PATTERNS) {
    if (pattern.test(relativePath)) {
      priority = 'high';
      break;
    }
  }

  return { path: relativePath, language, should_scan: true, priority };
}

export function filterScannableFiles(files: string[]): FileClassification[] {
  return files.map(classifyFile).filter((f) => f.should_scan);
}

export function getGitDiffFiles(cwd?: string): string[] {
  try {
    const workDir = cwd || process.cwd();
    const result = execSync('git diff --name-only --diff-filter=ACM', {
      cwd: workDir,
      encoding: 'utf-8',
    });
    return result.split('\n').filter((f) => f.trim());
  } catch {
    return [];
  }
}

export function getStagedFiles(cwd?: string): string[] {
  try {
    const workDir = cwd || process.cwd();
    const result = execSync('git diff --cached --name-only --diff-filter=ACM', {
      cwd: workDir,
      encoding: 'utf-8',
    });
    return result.split('\n').filter((f) => f.trim());
  } catch {
    return [];
  }
}

export function getGitTrackedFiles(cwd?: string): string[] {
  try {
    const workDir = cwd || process.cwd();
    const result = execSync('git ls-files', { cwd: workDir, encoding: 'utf-8' });
    return result.split('\n').filter((f) => f.trim());
  } catch {
    return [];
  }
}

export async function getModifiedLineRanges(
  file: string,
  cwd?: string,
): Promise<Array<{ start: number; end: number }>> {
  const workDir = cwd || process.cwd();
  return new Promise((resolve) => {
    exec(`git diff HEAD -- "${file}"`, { cwd: workDir, encoding: 'utf-8' }, (err, stdout) => {
      if (err || !stdout) {
        resolve([]);
        return;
      }
      const ranges: Array<{ start: number; end: number }> = [];
      const lines = stdout.split('\n');
      for (const line of lines) {
        const match = line.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/);
        if (match) {
          const start = parseInt(match[1], 10);
          const count = match[2] ? parseInt(match[2], 10) : 1;
          ranges.push({ start, end: start + count - 1 });
        }
      }
      resolve(ranges);
    });
  });
}
