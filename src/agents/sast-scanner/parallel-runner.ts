import os from 'os';
import { SemgrepRunner } from '../../tools/semgrep-wrapper';
import { SemgrepFinding, SecurityFinding } from '../../types';

const DEFAULT_CONCURRENCY = Math.max(1, os.cpus().length - 1);

export interface ParallelScanOptions {
  concurrency?: number;
  rulesPath?: string;
  timeout?: number;
  onProgress?: (completed: number, total: number) => void;
}

interface BatchResult {
  findings: SemgrepFinding[];
  errors: string[];
  durationMs: number;
}

export class ParallelSemgrepRunner {
  private runner: SemgrepRunner;
  private concurrency: number;

  constructor(options: ParallelScanOptions = {}) {
    this.runner = new SemgrepRunner({
      rulesPath: options.rulesPath,
      timeout: options.timeout,
    });
    this.concurrency = Math.max(1, options.concurrency || DEFAULT_CONCURRENCY);
  }

  async scanFiles(
    files: string[],
    options?: ParallelScanOptions,
  ): Promise<{ findings: SemgrepFinding[]; errors: string[]; durationMs: number }> {
    const startTime = Date.now();
    const allFindings: SemgrepFinding[] = [];
    const allErrors: string[] = [];
    const concurrency = options?.concurrency || this.concurrency;

    // Split files into batches based on concurrency
    const batchSize = Math.max(1, Math.ceil(files.length / concurrency));
    const batches: string[][] = [];
    for (let i = 0; i < files.length; i += batchSize) {
      batches.push(files.slice(i, i + batchSize));
    }

    let completedFiles = 0;

    // Process batches in parallel groups
    for (let i = 0; i < batches.length; i += concurrency) {
      const group = batches.slice(i, i + concurrency);
      const results = await Promise.all(
        group.map(async (batch) => {
          try {
            const findings = await this.runner.scanFiles(batch);
            return { findings, errors: [], durationMs: 0 } as BatchResult;
          } catch (err) {
            return {
              findings: [],
              errors: [err instanceof Error ? err.message : 'Scan failed'],
              durationMs: 0,
            } as BatchResult;
          }
        }),
      );

      for (const result of results) {
        allFindings.push(...result.findings);
        allErrors.push(...result.errors);
      }
      completedFiles += group.reduce((sum, b) => sum + b.length, 0);
      options?.onProgress?.(Math.min(completedFiles, files.length), files.length);
    }

    return {
      findings: allFindings,
      errors: allErrors,
      durationMs: Date.now() - startTime,
    };
  }

  async scanWithMultipleConfigs(
    files: string[],
    configs: string[],
    options?: ParallelScanOptions,
  ): Promise<{ findings: SemgrepFinding[]; errors: string[]; durationMs: number }> {
    const startTime = Date.now();
    const allFindings: SemgrepFinding[] = [];
    const allErrors: string[] = [];

    // Run each config set in parallel
    const configPromises = configs.map(async (config) => {
      try {
        const findings = await this.runner.scan(files, config);
        return { findings, errors: [] };
      } catch (err) {
        return {
          findings: [],
          errors: [err instanceof Error ? err.message : `Config ${config} failed`],
        };
      }
    });

    const results = await Promise.all(configPromises);
    for (const r of results) {
      allFindings.push(...r.findings);
      allErrors.push(...r.errors);
    }

    return {
      findings: allFindings,
      errors: allErrors,
      durationMs: Date.now() - startTime,
    };
  }
}
