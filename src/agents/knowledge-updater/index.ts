import https from 'https';
import { z } from 'zod';

const NpmAdvisorySchema = z.object({
  objects: z.array(
    z.object({
      advisory: z.object({
        id: z.number(),
        title: z.string(),
        severity: z.string(),
        cwe: z.array(z.string()),
        url: z.string(),
        vulnerable_versions: z.string(),
        patched_versions: z.string(),
        module_name: z.string(),
        findings: z.array(z.any()),
      }),
    }),
  ),
  total: z.number(),
});

export interface AdvisoryEntry {
  id: string;
  title: string;
  severity: string;
  cwe: string[];
  url: string;
  moduleName: string;
  vulnerableVersions: string;
  patchedVersions: string;
  publishedDate: string;
}

const NVD_CVESchema = z.object({
  vulnerabilities: z.array(
    z.object({
      cve: z.object({
        id: z.string(),
        published: z.string(),
        lastModified: z.string(),
        descriptions: z.array(
          z.object({
            lang: z.string(),
            value: z.string(),
          }),
        ),
        metrics: z.any().optional(),
      }),
    }),
  ),
});

export interface NVEEntry {
  id: string;
  description: string;
  publishedDate: string;
  severity: string;
  score: number;
}

const OWASP_ECOSYSTEM_PACKAGES = [
  'express', 'jsonwebtoken', 'bcrypt', 'prisma', 'mongoose', 'sequelize',
  'mysql2', 'pg', 'passport', 'helmet', 'cors', 'dotenv', 'axios',
  'lodash', 'moment', 'ws', 'socket.io', 'multer', 'compression',
  'body-parser', 'cookie-parser', 'express-session', 'connect-redis',
  'jsonwebtoken', 'knex', 'typeorm', 'nest', 'next', 'react', 'vue',
];

const NVD_KEYWORDS = ['node.js', 'python', 'express', 'django', 'flask', 'spring', 'laravel'];

export class KnowledgeUpdater {
  private npmRegistryUrl: string;
  private nvdApiUrl: string;
  private owaspBlogUrl: string;
  private lastUpdate: Date | null;

  constructor() {
    this.npmRegistryUrl = 'https://registry.npmjs.org';
    this.nvdApiUrl = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
    this.owaspBlogUrl = 'https://owasp.org/www-project-top-ten/';
    this.lastUpdate = null;
  }

  private async fetch(url: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const req = https.get(
        url,
        { headers: { 'User-Agent': 'vibe-security-guard-agent/1.0' } },
        (res) => {
          let data = '';
          res.on('data', (chunk) => (data += chunk));
          res.on('end', () => resolve(data));
          res.on('error', reject);
        },
      );
      req.on('error', reject);
      req.setTimeout(30000, () => {
        req.destroy();
        reject(new Error('Request timed out'));
      });
    });
  }

  async crawlNpmAdvisories(): Promise<AdvisoryEntry[]> {
    const results: AdvisoryEntry[] = [];

    for (const pkg of OWASP_ECOSYSTEM_PACKAGES) {
      try {
        const url = `${this.npmRegistryUrl}/-/npm/v1/security/advisories?package=${pkg}`;
        const data = await this.fetch(url);
        const parsed = JSON.parse(data);

        const objects = parsed.objects || [];
        for (const obj of objects) {
          const adv = obj.advisory;
          if (adv) {
            results.push({
              id: `NPM-${adv.id}`,
              title: adv.title || '',
              severity: adv.severity || 'unknown',
              cwe: adv.cwe || [],
              url: adv.url || '',
              moduleName: adv.module_name || pkg,
              vulnerableVersions: adv.vulnerable_versions || '',
              patchedVersions: adv.patched_versions || '',
              publishedDate: new Date().toISOString(),
            });
          }
        }

        await new Promise((r) => setTimeout(r, 200));
      } catch {
        // Skip packages that timeout or fail
      }
    }

    return results;
  }

  async crawlNVD(daysBack = 7): Promise<NVEEntry[]> {
    const results: NVEEntry[] = [];
    const pubEndDate = new Date().toISOString().split('T')[0];
    const pubStartDate = new Date(
      Date.now() - daysBack * 24 * 60 * 60 * 1000,
    )
      .toISOString()
      .split('T')[0];

    for (const keyword of NVD_KEYWORDS) {
      try {
        const url = `${this.nvdApiUrl}?keywordSearch=${encodeURIComponent(keyword)}&pubStartDate=${pubStartDate}&pubEndDate=${pubEndDate}&resultsPerPage=20`;
        const data = await this.fetch(url);
        const parsed = JSON.parse(data);

        const vulns = parsed.vulnerabilities || [];
        for (const v of vulns) {
          const cve = v.cve;
          if (cve) {
            const engDesc =
              cve.descriptions?.find((d: { lang: string }) => d.lang === 'en')?.value ||
              '';
            let score = 0;
            let severity = 'UNKNOWN';
            try {
              const cvssData = cve.metrics?.cvssMetricV31?.[0]?.cvssData;
              if (cvssData) {
                score = cvssData.baseScore || 0;
                severity = cvssData.baseSeverity || 'UNKNOWN';
              }
            } catch {
              // No CVSS data available
            }

            results.push({
              id: cve.id || '',
              description: engDesc,
              publishedDate: cve.published || '',
              severity,
              score,
            });
          }
        }

        await new Promise((r) => setTimeout(r, 6000));
      } catch {
        // Skip failed NVD queries
      }
    }

    return results;
  }

  async crawlOWASP(): Promise<Array<{ title: string; url: string; summary: string }>> {
    const results: Array<{ title: string; url: string; summary: string }> = [];
    try {
      const data = await this.fetch(this.owaspBlogUrl);
      // Extract OWASP Top 10 entries from HTML
      const matches = data.match(
        /<h[23][^>]*>(A\d+:.*?)<\/h[23][^>]*>/gi,
      );
      if (matches) {
        for (const match of matches) {
          const clean = match.replace(/<[^>]+>/g, '').trim();
          results.push({
            title: clean,
            url: 'https://owasp.org/www-project-top-ten/',
            summary: `OWASP Top 10 2021: ${clean}`,
          });
        }
      }
    } catch {
      // Skip failed OWASP crawl
    }
    return results;
  }

  async generateKnowledgeUpdate(): Promise<{
    advisories: AdvisoryEntry[];
    cves: NVEEntry[];
    owasp: Array<{ title: string; url: string; summary: string }>;
    generatedAt: string;
  }> {
    const [advisories, cves, owasp] = await Promise.all([
      this.crawlNpmAdvisories(),
      this.crawlNVD(7),
      this.crawlOWASP(),
    ]);

    this.lastUpdate = new Date();
    return {
      advisories,
      cves,
      owasp,
      generatedAt: this.lastUpdate.toISOString(),
    };
  }

  getLastUpdateTime(): Date | null {
    return this.lastUpdate;
  }
}

export async function runWeeklyUpdate(): Promise<void> {
  const updater = new KnowledgeUpdater();
  const data = await updater.generateKnowledgeUpdate();

  // Write to knowledge base
  const fs = await import('fs');
  const path = await import('path');

  const kbPath = path.resolve(process.cwd(), 'SECOND-KNOWLEDGE-BRAIN.md');
  let kbContent = '';

  if (fs.existsSync(kbPath)) {
    kbContent = fs.readFileSync(kbPath, 'utf-8');
  }

  const updateSection = `
## ═══ AUTO-UPDATE: ${new Date().toISOString()} ═══

### NPM Advisories (${data.advisories.length} entries)
${data.advisories.slice(0, 20).map((a) => `- [${a.id}] **${a.moduleName}** — ${a.title} (${a.severity.toUpperCase()}) [${a.vulnerableVersions}]`).join('\n')}

### NVD CVEs (${data.cves.length} entries)
${data.cves.slice(0, 20).map((c) => `- [${c.id}] ${c.description.substring(0, 200)}... (Score: ${c.score}, Severity: ${c.severity})`).join('\n')}

### OWASP Updates
${data.owasp.map((o) => `- ${o.title}`).join('\n')}

---

`;

  const updatedContent = kbContent.replace(
    /## 📅 Update Log/,
    updateSection + '\n## 📅 Update Log',
  );

  // Update the update log
  const logEntry = `\n| ${new Date().toISOString().split('T')[0]} | ${data.advisories.length + data.cves.length} entries | npm advisories, NVD, OWASP | Automated weekly update |`;

  const finalContent = updatedContent + logEntry;

  fs.writeFileSync(kbPath, finalContent, 'utf-8');
}

export function scheduleWeeklyUpdate(): NodeJS.Timeout {
  const sevenDays = 7 * 24 * 60 * 60 * 1000;
  return setTimeout(() => {
    runWeeklyUpdate().catch(console.error);
  }, sevenDays);
}
