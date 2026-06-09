import { spawn } from 'child_process';
import path from 'path';
import { SemgrepFindingRaw, SemgrepFinding } from '../types';

const DEFAULT_RULES_PATH = path.resolve(__dirname, '..', 'rules', 'semgrep');

function semgrepSeverityToSeverity(s: string): 'ERROR' | 'WARNING' | 'INFO' {
  if (s === 'ERROR' || s === 'WARNING' || s === 'INFO') return s;
  return 'WARNING';
}

function parseSemgrepOutput(json: { results: SemgrepFindingRaw[] }): SemgrepFinding[] {
  return (json.results || []).map((r) => ({
    rule_id: r.check_id,
    file: r.path,
    line_start: r.start.line,
    line_end: r.end.line,
    col_start: r.start.col,
    col_end: r.end.col,
    severity: semgrepSeverityToSeverity(r.extra.severity),
    message: r.extra.message,
    vulnerable_code: r.extra.lines || '',
    metadata: r.extra.metadata || {},
    fix_suggestion: r.extra.fix,
  }));
}

export interface SemgrepRunnerOptions {
  rulesPath?: string;
  timeout?: number;
  config?: string;
}

const DEFAULT_TIMEOUT = 120_000;

export class SemgrepRunner {
  private rulesPath: string;
  private timeout: number;
  private config: string;

  constructor(options: SemgrepRunnerOptions = {}) {
    this.rulesPath = options.rulesPath || DEFAULT_RULES_PATH;
    this.timeout = options.timeout || DEFAULT_TIMEOUT;
    this.config = options.config || 'auto';
  }

  private buildArgs(files: string[], configOverrides?: string): string[] {
    const args: string[] = ['scan', '--json'];
    const config = configOverrides || this.config;

    if (config === 'auto') {
      args.push('--config', 'auto');
    } else if (config === 'rules_dir') {
      args.push('--config', this.rulesPath);
    } else {
      args.push('--config', config);
    }

    args.push(...files);
    return args;
  }

  async scan(files: string[], configOverrides?: string): Promise<SemgrepFinding[]> {
    return new Promise((resolve, reject) => {
      const args = this.buildArgs(files, configOverrides);
      const proc = spawn('semgrep', args, {
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      let stdout = '';
      let stderr = '';

      proc.stdout?.on('data', (d: Buffer) => {
        stdout += d.toString();
      });

      proc.stderr?.on('data', (d: Buffer) => {
        stderr += d.toString();
      });

      const timer = setTimeout(() => {
        proc.kill('SIGTERM');
        reject(new Error(`Semgrep scan timed out after ${this.timeout}ms`));
      }, this.timeout);

      proc.on('close', (code) => {
        clearTimeout(timer);
        if (code === 0 || code === 1) {
          try {
            const parsed = JSON.parse(stdout);
            const findings = parseSemgrepOutput(parsed);
            resolve(findings);
          } catch {
            resolve([]);
          }
        } else if (code === 2) {
          resolve([]);
        } else {
          reject(new Error(`Semgrep exited with code ${code}: ${stderr}`));
        }
      });

      proc.on('error', (err) => {
        clearTimeout(timer);
        reject(new Error(`Failed to spawn semgrep: ${err.message}`));
      });
    });
  }

  async scanDirectory(directory: string): Promise<SemgrepFinding[]> {
    return this.scan([directory]);
  }

  async scanFiles(files: string[]): Promise<SemgrepFinding[]> {
    return this.scan(files);
  }

  async scanCode(code: string, language: string): Promise<SemgrepFinding[]> {
    const fs = await import('fs');
    const os = await import('os');
    const tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'semgrep-'));

    const ext = language === 'typescript' ? '.ts' :
      language === 'javascript' ? '.js' :
      language === 'python' ? '.py' :
      language === 'go' ? '.go' :
      language === 'java' ? '.java' :
      language === 'php' ? '.php' : '.txt';

    const tmpFile = path.join(tmpDir, `code${ext}`);
    await fs.promises.writeFile(tmpFile, code, 'utf-8');

    try {
      const findings = await this.scan([tmpDir]);
      return findings.map((f) => ({
        ...f,
        file: f.file.replace(tmpDir + path.sep, ''),
      }));
    } finally {
      await fs.promises.rm(tmpDir, { recursive: true, force: true });
    }
  }

  static isInstalled(): Promise<boolean> {
    return new Promise((resolve) => {
      const proc = spawn('semgrep', ['--version'], { stdio: 'ignore' });
      proc.on('close', (code) => resolve(code === 0));
      proc.on('error', () => resolve(false));
    });
  }
}
