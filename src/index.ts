export { SecurityOrchestrator } from './agents/orchestrator';
export { LLMClient } from './tools/llm-client';
export { SemgrepRunner } from './tools/semgrep-wrapper';
export { LLMAnalyzer } from './agents/llm-analyzer/index';
export { PatchGenerator } from './agents/patch-generator/index';
export { ExplanationGenerator } from './agents/explanation-generator/index';
export { maskSecrets, unmaskSecrets } from './agents/secret-masker';
export { extractAnalysisContext } from './agents/context-extractor';
export { RuleRegistry } from './agents/sast-scanner/rule-registry';
export { ParallelSemgrepRunner } from './agents/sast-scanner/parallel-runner';
export { CIIntegration } from './agents/ci-integration/index';
export { KnowledgeUpdater, runWeeklyUpdate, scheduleWeeklyUpdate } from './agents/knowledge-updater/index';
export { extractCandidatePattern, saveDiscoveredRules } from './agents/knowledge-updater/pattern-discovery';
export { deduplicateFindings, filterBySeverity, mergeFindings } from './agents/report-generator/deduplicator';
export { computeConfidenceScore, scoreFindings, prioritizeFindings, classifyOwaspCategory } from './agents/llm-analyzer/confidence-scorer';
export {
  generateJsonReport,
  generateMarkdownReport,
  generateSarifReport,
  saveReport,
  computeExitCode,
  computeStats,
} from './agents/report-generator/index';
export { validatePatch, generateUnifiedDiff } from './tools/patch-validator';
export {
  classifyFile,
  filterScannableFiles,
  getGitDiffFiles,
  getStagedFiles,
  getGitTrackedFiles,
  getModifiedLineRanges,
} from './tools/diff-parser';

export * from './types';
