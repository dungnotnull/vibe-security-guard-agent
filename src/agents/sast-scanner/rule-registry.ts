import fs from 'fs';
import path from 'path';

export interface RuleFile {
  path: string;
  language: string;
  ruleCount: number;
  severity: 'error' | 'warning' | 'info' | 'mixed';
  categories: string[];
  enabled: boolean;
}

export interface RuleStats {
  totalRules: number;
  byLanguage: Record<string, number>;
  bySeverity: Record<string, number>;
  byCategory: Record<string, number>;
  byOwaspCategory: Record<string, number>;
  files: RuleFile[];
}

interface YamlRule {
  id?: string;
  severity?: string;
  languages?: string[];
  metadata?: { owasp?: string; cwe?: string };
}

function parseYamlRules(content: string): YamlRule[] {
  const rules: YamlRule[] = [];
  const lines = content.split('\n');
  let currentRule: YamlRule | null = null;

  for (const line of lines) {
    if (line.match(/^\s*-\s+id:\s*(.+)/)) {
      if (currentRule) rules.push(currentRule);
      currentRule = { id: line.replace(/^\s*-\s+id:\s*(.+)/, '$1').trim() };
    } else if (currentRule) {
      const sev = line.match(/^\s+severity:\s*(.+)/);
      if (sev) currentRule.severity = sev[1].trim();
      const lang = line.match(/^\s+languages:\s*\[(.+)\]/);
      if (lang) currentRule.languages = lang[1].split(',').map((s: string) => s.trim());
      const owasp = line.match(/owasp:\s*(.+)/);
      if (owasp && currentRule.metadata) currentRule.metadata.owasp = owasp[1].trim();
      else if (owasp) currentRule.metadata = { owasp: owasp[1].trim() };
    }
  }
  if (currentRule) rules.push(currentRule);
  return rules;
}

export class RuleRegistry {
  private rulesDir: string;
  private rules: Map<string, RuleFile>;
  private statsCache: RuleStats | null;

  constructor(rulesDir?: string) {
    this.rulesDir = rulesDir || path.resolve(__dirname, '..', '..', 'rules', 'semgrep');
    this.rules = new Map();
    this.statsCache = null;
  }

  discoverRules(): RuleFile[] {
    const files: RuleFile[] = [];
    this.walkDir(this.rulesDir, files);
    this.rules.clear();
    for (const f of files) {
      this.rules.set(f.path, f);
    }
    return files;
  }

  private walkDir(dir: string, results: RuleFile[]) {
    if (!fs.existsSync(dir)) return;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        this.walkDir(fullPath, results);
      } else if (entry.name.endsWith('.yml') || entry.name.endsWith('.yaml')) {
        try {
          const content = fs.readFileSync(fullPath, 'utf-8');
          const parsed = parseYamlRules(content);
          const sevs = new Set(parsed.map((r) => r.severity).filter(Boolean));
          const langs = new Set<string>();
          const cats = new Set<string>();
          for (const r of parsed) {
            r.languages?.forEach((l: string) => langs.add(l));
            if (r.metadata?.owasp) cats.add(r.metadata.owasp);
          }

          let severity: 'error' | 'warning' | 'info' | 'mixed' = 'mixed';
          if (sevs.size === 1) {
            const s = sevs.values().next().value as string;
            if (['error', 'warning', 'info'].includes(s)) severity = s as 'error' | 'warning' | 'info';
          }

          const relPath = path.relative(this.rulesDir, fullPath).replace(/\\/g, '/');
          results.push({
            path: relPath,
            language: [...langs].join(',') || 'unknown',
            ruleCount: parsed.length,
            severity,
            categories: [...cats],
            enabled: true,
          });
        } catch {
          // Skip unparseable files
        }
      }
    }
  }

  getRuleFiles(language?: string): RuleFile[] {
    const all = [...this.rules.values()];
    if (!language) return all;
    return all.filter(
      (f) => f.language === 'unknown' || f.language.includes(language),
    );
  }

  getStats(): RuleStats {
    if (this.statsCache) return this.statsCache;

    const files = this.discoverRules();
    const byLanguage: Record<string, number> = {};
    const bySeverity: Record<string, number> = {};
    const byCategory: Record<string, number> = {};
    const byOwaspCategory: Record<string, number> = {};

    for (const f of files) {
      byLanguage[f.language] = (byLanguage[f.language] || 0) + f.ruleCount;
      bySeverity[f.severity] = (bySeverity[f.severity] || 0) + f.ruleCount;
      for (const cat of f.categories) {
        byOwaspCategory[cat] = (byOwaspCategory[cat] || 0) + 1;
      }
    }

    this.statsCache = {
      totalRules: files.reduce((s, f) => s + f.ruleCount, 0),
      byLanguage,
      bySeverity,
      byCategory,
      byOwaspCategory,
      files,
    };
    return this.statsCache;
  }

  findDuplicateRules(): Array<{ ruleId: string; files: string[] }> {
    const files = this.discoverRules();
    const ruleMap = new Map<string, string[]>();

    for (const f of files) {
      const fullPath = path.join(this.rulesDir, f.path);
      if (!fs.existsSync(fullPath)) continue;
      const content = fs.readFileSync(fullPath, 'utf-8');
      const parsed = parseYamlRules(content);
      for (const rule of parsed) {
        if (!rule.id) continue;
        const existing = ruleMap.get(rule.id) || [];
        existing.push(f.path);
        ruleMap.set(rule.id, existing);
      }
    }

    return [...ruleMap.entries()]
      .filter(([, paths]) => paths.length > 1)
      .map(([ruleId, paths]) => ({ ruleId, files: paths }));
  }

  getOfficialRulePacks(): string[] {
    return ['p/owasp-top-ten', 'p/secrets', 'p/javascript', 'p/python', 'p/java', 'p/go', 'p/php'];
  }

  getRulesConfigForScan(targetFiles: string[]): string[] {
    const exts = new Set(targetFiles.map((f) => path.extname(f).toLowerCase()));
    const configs: string[] = [];

    // Always include our custom rules
    configs.push(this.rulesDir);

    // Add official packs based on file types
    if (exts.has('.ts') || exts.has('.tsx') || exts.has('.js') || exts.has('.jsx')) {
      configs.push('p/javascript');
    }
    if (exts.has('.py')) configs.push('p/python');
    if (exts.has('.go')) configs.push('p/go');
    if (exts.has('.php')) configs.push('p/php');
    if (exts.has('.java')) configs.push('p/java');

    configs.push('p/secrets');
    configs.push('p/owasp-top-ten');

    return configs;
  }
}
