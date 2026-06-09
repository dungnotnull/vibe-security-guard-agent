# Contributing to vibe-security-guard

Thanks for wanting to help! This document covers how to contribute.

## Development Setup

```bash
git clone https://github.com/vibe-security-guard/vibe-security-guard-agent.git
cd vibe-security-guard-agent
npm install
npm run build
```

## Project Structure

```
src/
├── agents/
│   ├── orchestrator.ts          # Main scan pipeline coordinator
│   ├── sast-scanner/
│   │   ├── rule-registry.ts     # Rule discovery, stats, dedup
│   │   └── parallel-runner.ts   # Parallel Semgrep execution
│   ├── llm-analyzer/
│   │   ├── index.ts             # LLM verification + deep analysis
│   │   └── confidence-scorer.ts # Signal-based confidence scoring
│   ├── patch-generator/
│   │   └── index.ts             # Template + LLM patch generation
│   ├── report-generator/
│   │   ├── index.ts             # JSON/Markdown/SARIF reports
│   │   └── deduplicator.ts      # Finding deduplication engine
│   ├── explanation-generator/
│   │   └── index.ts             # Vietnamese educational explanations
│   ├── ci-integration/
│   │   └── index.ts             # GitHub PR comments, SARIF upload
│   ├── knowledge-updater/
│   │   ├── index.ts             # npm/NVD/OWASP crawlers
│   │   └── pattern-discovery.ts # LLM findings → Semgrep rules
│   ├── secret-masker.ts         # SHA256 secret hashing
│   └── context-extractor.ts     # Code context for LLM analysis
├── tools/
│   ├── semgrep-wrapper.ts       # Semgrep CLI wrapper
│   ├── llm-client.ts            # Anthropic API client
│   ├── diff-parser.ts           # Git diff + file routing
│   └── patch-validator.ts       # Syntax + signature validation
├── rules/semgrep/               # 69 Semgrep rules across 11 files
├── prompts/                     # LLM prompt templates
├── cli.ts                       # Commander.js CLI entry
├── index.ts                     # Public API exports
└── types.ts                     # TypeScript type definitions
```

## Adding a New Semgrep Rule

1. Identify which YAML file the rule belongs to (or create a new one)
2. Follow the existing pattern format:

```yaml
- id: your-rule-id
  languages: [javascript, typescript]
  severity: ERROR
  message: >
    Description of the vulnerability and how to fix it.
  metadata:
    cwe: CWE-XXX
    owasp: AXX_2021
    confidence: HIGH
  patterns:
    - pattern-either:
        - pattern: |
            vulnerableCode($UNTRUSTED_INPUT)
```

3. Add a Vietnamese explanation template in `src/agents/explanation-generator/index.ts`
4. Add CWE/OWASP mapping in `orchestrator.ts` `RULE_TO_CWE`
5. Run `npm run build` to verify compilation

## Adding a New Patch Template

Add to `src/agents/patch-generator/index.ts` `PATCH_TEMPLATES`:

```typescript
'your-rule-id': (code: string) => {
  return code.replace(
    /vulnerablePattern/g,
    '// SECURITY FIX: short explanation\nsecureReplacement',
  );
},
```

## Code Style

- TypeScript strict mode
- No unnecessary comments — code should be self-documenting
- Error handling: catch at boundaries, throw meaningful errors
- SECURITY FIX comments are mandatory in all generated patches
- Functions must validate their inputs

## Commit Guidelines

Commits should follow conventional commits format (not enforced, but appreciated).

## Before Submitting

- Run `npm run typecheck` — must pass with zero errors
- Run `npm run lint` — must pass
- If adding rules, verify they fire on vulnerable samples and NOT on clean samples

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
