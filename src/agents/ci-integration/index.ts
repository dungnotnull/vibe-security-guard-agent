import { ScanResult, SecurityFinding } from '../../types';
import { generateMarkdownReport, generateSarifReport } from '../report-generator/index';

interface GitHubClientConfig {
  token?: string;
  owner?: string;
  repo?: string;
  prNumber?: number;
}

interface ReviewComment {
  path: string;
  line: number;
  body: string;
  side?: 'LEFT' | 'RIGHT';
}

export class CIIntegration {
  private config: GitHubClientConfig;

  constructor(config: GitHubClientConfig = {}) {
    this.config = config;
    this.config.token = config.token || process.env.GITHUB_TOKEN || '';
    this.config.owner = config.owner || process.env.GITHUB_REPOSITORY_OWNER || '';
    this.config.repo = config.repo || process.env.GITHUB_REPOSITORY?.split('/')[1] || '';
  }

  isConfigured(): boolean {
    return !!(this.config.token && this.config.owner && this.config.repo && this.config.prNumber);
  }

  private async githubApi(path: string, method = 'GET', body?: unknown): Promise<unknown> {
    const url = `https://api.github.com${path}`;
    const response = await fetch(url, {
      method,
      headers: {
        Authorization: `Bearer ${this.config.token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
        'X-GitHub-Api-Version': '2022-11-28',
      },
      body: body ? JSON.stringify(body) : undefined,
    });

    if (!response.ok) {
      const err = await response.text();
      throw new Error(`GitHub API error (${response.status}): ${err}`);
    }

    return response.json();
  }

  async postPRComment(body: string): Promise<void> {
    if (!this.isConfigured()) return;

    await this.githubApi(
      `/repos/${this.config.owner}/${this.config.repo}/issues/${this.config.prNumber}/comments`,
      'POST',
      { body },
    );
  }

  async postInlineComments(comments: ReviewComment[]): Promise<void> {
    if (!this.isConfigured() || comments.length === 0) return;

    const pr = await this.githubApi(
      `/repos/${this.config.owner}/${this.config.repo}/pulls/${this.config.prNumber}`,
    ) as { head: { sha: string } };

    const review = {
      commit_id: pr.head.sha,
      event: 'COMMENT',
      comments: comments.map((c) => ({
        path: c.path,
        line: c.line,
        side: c.side || 'RIGHT',
        body: c.body,
      })),
    };

    await this.githubApi(
      `/repos/${this.config.owner}/${this.config.repo}/pulls/${this.config.prNumber}/reviews`,
      'POST',
      review,
    );
  }

  async uploadSarif(owner: string, repo: string, sarifContent: string): Promise<void> {
    const url = `https://api.github.com/repos/${owner}/${repo}/code-scanning/sarifs`;
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.config.token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        commit_sha: process.env.GITHUB_SHA || '',
        ref: process.env.GITHUB_REF || '',
        sarif: sarifContent,
        tool_name: 'vibe-security-guard',
      }),
    });

    if (!response.ok) {
      const err = await response.text();
      throw new Error(`SARIF upload failed (${response.status}): ${err}`);
    }
  }

  generateInlineComments(findings: SecurityFinding[]): ReviewComment[] {
    const comments: ReviewComment[] = [];
    const maxComments = 50;

    for (const f of findings.slice(0, maxComments)) {
      const sev = f.severity === 'CRITICAL' ? '🔴' :
        f.severity === 'HIGH' ? '🟠' :
        f.severity === 'MEDIUM' ? '🟡' : '';

      let body = `**${sev} ${f.severity}: ${f.message}**\n\n`;
      body += `📋 CWE: ${f.cwe_id} | ${f.category}\n\n`;

      if (f.explanation_vi.risk) {
        body += `${f.explanation_vi.risk}\n\n`;
      }

      if (f.patch) {
        body += '**Suggested fix:**\n```suggestion\n';
        body += f.patch.patched_code.trim();
        body += '\n```\n';
      }

      comments.push({
        path: f.file,
        line: f.line_start,
        body,
      });
    }

    return comments;
  }

  async submitScanResult(result: ScanResult): Promise<void> {
    if (!this.isConfigured()) return;

    const report = generateMarkdownReport(result);

    // Post summary comment
    await this.postPRComment(report);

    // Post inline comments for CRITICAL and HIGH
    const criticalHigh = result.findings.filter(
      (f) => f.severity === 'CRITICAL' || f.severity === 'HIGH',
    );
    if (criticalHigh.length > 0) {
      const inlineComments = this.generateInlineComments(criticalHigh);
      await this.postInlineComments(inlineComments);
    }
  }
}
