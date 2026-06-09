import crypto from 'crypto';
import { SecurityFinding } from '../../types';

interface FindingFingerprint {
  hash: string;
  ruleId: string;
  file: string;
  lineStart: number;
  severity: string;
  category: string;
}

function createFingerprint(finding: SecurityFinding): FindingFingerprint {
  const key = [
    finding.rule_id,
    finding.category,
    finding.file,
    finding.line_start,
    finding.vulnerable_code?.trim()?.substring(0, 200) || '',
  ].join('|');

  return {
    hash: crypto.createHash('sha256').update(key).digest('hex').substring(0, 16),
    ruleId: finding.rule_id,
    file: finding.file,
    lineStart: finding.line_start,
    severity: finding.severity,
    category: finding.category,
  };
}

function sameCategory(cat1: string, cat2: string): boolean {
  const normalize = (c: string) => c.replace(/^A\d+_/, '').toLowerCase();
  return normalize(cat1) === normalize(cat2);
}

export interface DedupResult {
  findings: SecurityFinding[];
  removedCount: number;
  removedFindings: SecurityFinding[];
  duplicateGroups: Array<{ representative: SecurityFinding; duplicates: SecurityFinding[] }>;
}

export function deduplicateFindings(findings: SecurityFinding[]): DedupResult {
  const seen = new Map<string, SecurityFinding>();
  const groups = new Map<string, SecurityFinding[]>();
  const removed: SecurityFinding[] = [];

  for (const finding of findings) {
    const fp = createFingerprint(finding);

    // Exact hash match
    if (seen.has(fp.hash)) {
      removed.push(finding);
      const group = groups.get(fp.hash) || [];
      group.push(finding);
      groups.set(fp.hash, group);
      continue;
    }

    // Neighbor match: same file, same line range, same category
    let isDuplicate = false;
    for (const [existingHash, existingFinding] of seen.entries()) {
      if (
        existingFinding.file === finding.file &&
        Math.abs(existingFinding.line_start - finding.line_start) <= 2 &&
        sameCategory(existingFinding.category, finding.category) &&
        (existingFinding.severity === finding.severity ||
          severityRank(finding.severity) <= severityRank(existingFinding.severity))
      ) {
        removed.push(finding);
        const group = groups.get(existingHash) || [];
        group.push(finding);
        groups.set(existingHash, group);
        isDuplicate = true;
        break;
      }
    }

    if (!isDuplicate) {
      seen.set(fp.hash, finding);
    }
  }

  const duplicateGroups: Array<{ representative: SecurityFinding; duplicates: SecurityFinding[] }> =
    [];
  for (const [hash, dups] of groups.entries()) {
    const rep = seen.get(hash);
    if (rep && dups.length > 0) {
      duplicateGroups.push({ representative: rep, duplicates: dups });
    }
  }

  return {
    findings: [...seen.values()],
    removedCount: removed.length,
    removedFindings: removed,
    duplicateGroups,
  };
}

function severityRank(severity: string): number {
  const ranks: Record<string, number> = {
    CRITICAL: 5,
    HIGH: 4,
    MEDIUM: 3,
    LOW: 2,
    INFO: 1,
  };
  return ranks[severity] || 0;
}

export function filterBySeverity(
  findings: SecurityFinding[],
  severities: string[],
): SecurityFinding[] {
  return findings.filter((f) => severities.includes(f.severity));
}

export function mergeFindings(
  existing: SecurityFinding[],
  incoming: SecurityFinding[],
): SecurityFinding[] {
  return deduplicateFindings([...existing, ...incoming]).findings;
}
