<p align="center">
  <img src="https://img.shields.io/badge/TypeScript-5.5-blue?logo=typescript" alt="TypeScript">
  <img src="https://img.shields.io/badge/Node.js-18%2B-brightgreen?logo=node.js" alt="Node.js">
  <img src="https://img.shields.io/badge/License-MIT-green" alt="License">
  <img src="https://img.shields.io/badge/OWASP-Top%2010-red" alt="OWASP">
  <img src="https://img.shields.io/badge/Rules-69-orange" alt="Rules">
  <img src="https://img.shields.io/badge/Languages-6-blueviolet" alt="Languages">
</p>

<h1 align="center">vibe-security-guard</h1>
<p align="center"><em>The automated security engineer that reviews every line an AI writes — and catches what it misses.</em></p>

---

## The Problem

When a developer prompts an AI: *"build me a user login API"*, the generated code works. Users can log in. Tests pass. But under the surface, the AI quietly produced code that:

- Stores passwords in plaintext
- Logs the raw JWT secret into error messages
- Concatenates user input directly into SQL queries
- Returns full stack traces to HTTP clients
- Uses `MD5` because "it's a hash function"

These are not subtle architectural flaws. They are **mechanical anti-patterns with zero legitimate use cases in production code** — and they are completely invisible to "it works" manual testing. AI assistants generate them because they prioritize functional correctness over security by default.

**vibe-security-guard** exists to close this gap. It is a dual-engine static analysis tool purpose-built for the AI-generated code era. It catches these vulnerabilities before attackers do.

---

## Architecture

```
                       ┌─────────────────────────┐
                       │         INPUT            │
                       │  git diff │ files │ dir  │
                       └───────────┬─────────────┘
                                   │
                       ┌───────────▼─────────────┐
                       │      FILE ROUTER         │
                       │  detect language         │
                       │  skip irrelevant files   │
                       │  prioritize risky paths  │
                       └───────────┬─────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              │                                        │
  ┌───────────▼─────────────┐          ┌──────────────────────────┐
  │  ENGINE 1: SEMGREP      │          │  ENGINE 1: SEMGREP        │
  │  (Custom Rules - 69)    │          │  (Official Packs)         │
  │                         │          │                            │
  │  • OWASP Top 10         │          │  • p/owasp-top-ten         │
  │  • AI-Generated         │          │  • p/secrets               │
  │    Antipatterns         │          │  • p/javascript            │
  │  • Crypto Misuse        │          │  • p/python / p/go / ...   │
  │  • Secrets Detection    │          │                            │
  │  • Language-Specific    │          │  Multi-config parallel     │
  │    (6 languages)        │          │  execution                 │
  └───────────┬─────────────┘          └────────────┬─────────────┘
              │                                      │
              └──────────────────┬───────────────────┘
                                 │
                    ┌────────────▼────────────┐
                    │   FINDING DEDUPLICATION  │
                    │   (fingerprint + neighbor│
                    │    match algorithm)      │
                    └────────────┬────────────┘
                                 │
                         ┌───────▼────────┐
                         │ CRITICAL/HIGH? │
                         └───┬───────┬────┘
                             │       │
                         Yes │       │ No / Low / Info
                             │       │
              ┌──────────────▼──┐    └──────────────┐
              │  ENGINE 2: LLM  │                   │
              │  (Claude)       │                   │
              │                 │                   │
              │  • Verify real  │                   │
              │    vulnerability│                   │
              │  • Generate     │                   │
              │    exploitation │                   │
              │    scenario     │                   │
              │  • Deep code    │                   │
              │    analysis     │                   │
              │  • Confidence   │                   │
              │    scoring      │                   │
              └───────┬─────────┘                   │
                      │                             │
       ┌──────────────▼──────────────┐              │
       │    PATCH GENERATOR           │              │
       │                              │              │
       │  • 7 Template Patches        │              │
       │    (deterministic, instant)  │              │
       │  • LLM Fallback              │              │
       │    (complex/novel cases)     │              │
       │  • Patch Validator           │              │
       │    (syntax + signature       │              │
       │     + Semgrep re-check)      │              │
       └──────────────┬───────────────┘              │
                      │                             │
                      └──────────────┬──────────────┘
                                     │
                      ┌──────────────▼──────────────┐
                      │     REPORT GENERATOR         │
                      │                              │
                      │  • JSON    (machine)         │
                      │  • Markdown (human, VI)      │
                      │  • SARIF   (GitHub Security) │
                      └──────────────┬───────────────┘
                                     │
                      ┌──────────────▼──────────────┐
                      │     CI/CD INTEGRATION        │
                      │                              │
                      │  • GitHub Actions            │
                      │  • PR Comments + Inline      │
                      │  • SARIF Upload              │
                      │  • Pre-commit Hook           │
                      │  • Docker Image              │
                      └──────────────────────────────┘
```

---

## Quick Start

```bash
# 1. Install Semgrep (required)
pip install semgrep

# 2. Install the guard
npm install -g vibe-security-guard

# 3. Run a fast scan (Semgrep only, < 10 seconds)
vibe-security scan --dir ./src

# 4. Run a full scan with LLM deep analysis
export ANTHROPIC_API_KEY="sk-ant-..."
vibe-security scan --dir ./src --mode full

# 5. View generated reports
vibe-security report

# 6. See available fix suggestions
vibe-security fix
```

---

## Installation

### Prerequisites

| Dependency | Version | How to Install |
|--------|------|-------|
| **Node.js** | ≥ 18.0.0 | [nodejs.org](https://nodejs.org/) or `nvm install 18` |
| **Semgrep** | Latest | `pip install semgrep` or `brew install semgrep` |
| **Anthropic API Key** | — | Optional, only for `--mode full`. Get one at [console.anthropic.com](https://console.anthropic.com/) |

### From npm (recommended)

```bash
npm install -g vibe-security-guard
```

### From source

```bash
git clone https://github.com/dungnotnull/vibe-security-guard-agent.git
cd vibe-security-guard-agent
npm install
npm run build
npm link
```

### Verify installation

```bash
vibe-security --version
vibe-security scan --help
```

---

## CLI Reference

### `vibe-security scan`

```
Usage: vibe-security scan [options]

Options:
  -d, --dir <directory>     Directory to scan (default: ".")
  -f, --files <files...>    Specific files to scan
  -m, --mode <mode>         Scan mode: fast or full (default: "fast")
  --fail-on <severities...> Severities that cause non-zero exit
                            (default: "CRITICAL,HIGH,MEDIUM")
  --include <patterns...>   File patterns to include (glob)
  --exclude <patterns...>   File patterns to exclude (glob)
  -o, --output <dir>        Output directory for reports
                            (default: "./security-reports")
```

**Modes:**
- `fast` — Semgrep only. Runs in < 10 seconds. No API calls. Suitable for pre-commit hooks and CI.
- `full` — Semgrep + Claude LLM analysis. Verifies findings, generates exploitation scenarios, produces patches. Requires `ANTHROPIC_API_KEY`.

### `vibe-security report`

```
Usage: vibe-security report [options]

Options:
  -i, --input <file>   Input JSON report (default: ./security-reports/security-report.json)
  -o, --output <dir>   Output directory (default: ./security-reports)
```

### `vibe-security fix`

```
Usage: vibe-security fix [options]

Options:
  -i, --input <file>   Input JSON report (default: ./security-reports/security-report.json)
```

---

## Vulnerabilities Detected

### Tier 1 — Auto-Detected by Semgrep (Pattern-Based)

| Category | OWASP | Rule File | Examples |
|--------|--------|--------|------|
| **SQL Injection** | A03 | `injection.yml` | String concatenation, template literals, `knex.raw()`, dynamic table names, DELETE/UPDATE injection |
| **Command Injection** | A03 | `injection.yml` | `exec()`, `execSync()`, `spawn("sh", ...)` with user-controlled input |
| **Hardcoded Secrets** | A02 | `secrets-detection.yml` | JWT secrets, API keys (`sk-...`), database passwords, AWS access keys (`AKIA...`), generic credentials |
| **Weak Cryptographic Hashes** | A02 | `crypto-misuse.yml` | MD5/SHA1 for passwords, `Math.random()` for tokens, AES-ECB mode, static IV usage |
| **JWT Vulnerabilities** | A07 | `authentication.yml` | Algorithm confusion (`alg: none`, RS256+HS256), hardcoded secrets, missing expiry |
| **Error Disclosure** | A05 | `error-handling.yml` | Stack trace exposure, raw Error objects in responses, sensitive data in `console.log` |
| **XSS** | A03 | `access-control.yml` | `innerHTML` injection, `document.write()`, unescaped output |
| **Path Traversal** | A01 | `access-control.yml` | User-controlled filenames in `fs.readFile()`, `createReadStream()` |
| **Missing Authentication** | A01 | `authentication.yml` | CRUD endpoints without auth middleware, admin routes without guards |
| **SSRF** | A10 | `injection.yml` | User-controlled URLs in `fetch()`, `axios.get()`, `axios.post()` |
| **CORS Misconfiguration** | A05 | `error-handling.yml` | Wildcard origins, missing security headers |
| **Mass Assignment** | A04 | `access-control.yml` | Spreading entire `req.body` into database create/update |
| **Prototype Pollution** | A08 | `access-control.yml` | `_.merge()` / `_.set()` with untrusted input |
| **Open Redirect** | A01 | `access-control.yml` | User-controlled URL in `res.redirect()` |

### Tier 2 — LLM-Analyzed (Semantic Understanding Required)

- Broken authentication logic (tokens validated incorrectly)
- Race conditions in critical sections (TOCTOU)
- Cryptographic misuse (correct algorithm, wrong parameters)
- Business logic bypass possibilities
- Authorization bypasses (user A accesses user B's data)
- JWT algorithm confusion attacks
- Sensitive data exposure in logs or error messages

### AI-Generated Code Anti-Patterns (9 Rules)

These patterns are specifically characteristic of AI-generated code:

| Pattern | Why AI Generates It | Rule |
|------|------|------|
| Password compared with `===` | "Direct comparison works for checking" | `vibe-password-direct-compare` |
| User object with password in HTTP response | "Return the user object" | `vibe-password-in-response` |
| JWT created without expiry | Default `.sign()` call missing options | `vibe-jwt-no-expiry` |
| CORS wildcard origin | "Let's allow all origins for development" | `vibe-cors-wildcard` |
| `console.log` with passwords/tokens | "Logging helps with debugging" | `vibe-debug-log-sensitive` |
| `res.json(err)` raw error exposure | "Return the error to help debugging" | `vibe-raw-error-response` |
| File upload with user-provided filename | "Use the original filename" | `vibe-unsafe-file-upload-filename` |
| Route handler without input validation | "Get the feature working first" | `vibe-missing-input-validation` |
| Open redirect with user-controlled URL | "Redirect where the user came from" | `vibe-open-redirect` |

---

## Supported Languages

| Language | Rule Count | Rule File | Key Frameworks |
|------|--------|------|--------|
| **TypeScript / JavaScript** | 39 | `injection.yml`, `authentication.yml`, `crypto-misuse.yml`, `secrets-detection.yml`, `error-handling.yml`, `access-control.yml`, `ai-generated-antipatterns.yml` | Express, Knex, Prisma, TypeORM, Sequelize, jsonwebtoken, bcrypt, crypto |
| **Python** | 8 | `python/python-security.yml` | Django, Flask, SQLAlchemy, hashlib, pickle, subprocess |
| **Go** | 7 | `go/go-security.yml` | `database/sql`, `os/exec`, `crypto`, `html/template`, `crypto/tls` |
| **Java** | 8 | `java/java-security.yml` | Spring Boot, JDBC, JdbcTemplate, ObjectInputStream, FileInputStream, Spring Security |
| **PHP** | 8 | `php/php-security.yml` | PDO/mysqli, raw SQL, file inclusion, unserialize, password hashing |

---

## Report Formats

### JSON (machine-readable)

```json
{
  "generated_at": "2026-06-09T12:00:00.000Z",
  "exit_code": 3,
  "stats": {
    "total_files": 45,
    "files_scanned": 42,
    "total_findings": 7,
    "by_severity": {
      "CRITICAL": 2,
      "HIGH": 3,
      "MEDIUM": 2,
      "LOW": 0,
      "INFO": 0
    },
    "scan_duration_ms": 4230,
    "llm_calls_made": 5,
    "errors": []
  },
  "findings": [...]
}
```

### Markdown (human-readable, Vietnamese explanations)

```markdown
### 🔴 CRITICAL — SQL Injection
**File**: `src/api/users.ts`, Lines 45-47
**CWE**: CWE-89 | **Category**: A03_INJECTION | **Confidence**: HIGH

**Rủi ro**: Code đang ghép nối trực tiếp dữ liệu từ người dùng vào câu truy vấn SQL.

**Kẻ tấn công có thể**: Gửi: username = "' OR '1'='1" để đăng nhập không cần mật khẩu...

**Cách sửa**: Dùng parameterized queries: db.query('SELECT * FROM users WHERE id = ?', [userId])...
```

### SARIF (GitHub Security Tab)

Fully SARIF 2.1.0 compliant. Uploads directly to GitHub Code Scanning for inline annotations in PRs and the Security tab dashboard.

---

## CI/CD Integration

### GitHub Actions

Drop this into `.github/workflows/security-guard.yml`:

```yaml
name: Security Guard
on:
  pull_request:
    types: [opened, synchronize]
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write
  pull-requests: write

jobs:
  security-scan:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - run: pip install semgrep

      - uses: actions/setup-node@v4
        with:
          node-version: '20'

      - run: npm install -g vibe-security-guard

      - run: vibe-security scan --dir . --mode fast --fail-on CRITICAL,HIGH
        env:
          ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
        continue-on-error: true

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: security-reports/security-report.sarif
```

### Or use the reusable action:

```yaml
- uses: vibe-security-guard/action@v1
  with:
    anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
    scan-mode: fast
    fail-on: CRITICAL,HIGH
    post-pr-comment: true
    upload-sarif: true
```

### Pre-commit Hook

```bash
# Install
cp scripts/pre-commit.sh .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit

# Or via husky
npx husky add .husky/pre-commit "npx vibe-security scan --mode fast --fail-on CRITICAL"
```

The hook scans staged files with Semgrep only (< 5 seconds) and blocks commits containing CRITICAL findings.

### Docker

```bash
docker build -t vibe-security-guard .
docker run -v $(pwd):/app -e ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY vibe-security-guard scan --dir /app --mode fast
```

---

## Exit Codes

| Code | Meaning | CI Behavior |
|------|---------|-------------|
| **0** | Clean scan — no findings, or only INFO/LOW | ✅ Pass |
| **1** | MEDIUM findings present (non-blocking by default) | ⚠️ Pass with warning |
| **2** | HIGH findings found | ❌ Block |
| **3** | CRITICAL findings found | ❌ Block + Alert |
| **4** | Scan error (Semgrep not installed, etc.) | ❌ Error |

---

## Severity Model

| Severity | Examples | Auto-Fix | CI Action |
|------|------|------|------|
| **CRITICAL** | SQL injection, command injection, eval(userInput), JWT `alg:none`, hardcoded admin credentials | ❌ Human approval required | ❌ Block merge |
| **HIGH** | Weak hash (MD5/SHA1), missing auth, SSRF, plaintext passwords | ❌ Human approval required | ❌ Block merge |
| **MEDIUM** | JWT without expiry, CORS wildcard, sensitive data in logs, stack trace exposure | ✅ Auto-apply on approval | ⚠️ Warning |
| **LOW** | Generic error messages, minor info disclosure, missing security headers | ✅ Suggest | ✅ Pass |
| **INFO** | Security best practices, verbose logging | — | ✅ Pass |

---

## Project Structure

```
vibe-security-guard-agent/
├── src/
│   ├── agents/
│   │   ├── orchestrator.ts              ◄── Main scan pipeline coordinator (465 lines)
│   │   ├── sast-scanner/
│   │   │   ├── rule-registry.ts         ◄── Rule discovery, stats, dedup analysis
│   │   │   └── parallel-runner.ts       ◄── Multi-config parallel Semgrep execution
│   │   ├── llm-analyzer/
│   │   │   ├── index.ts                 ◄── LLM verification + deep semantic analysis
│   │   │   └── confidence-scorer.ts     ◄── Signal-based confidence scoring engine
│   │   ├── patch-generator/
│   │   │   └── index.ts                 ◄── 7 template patches + LLM fallback pipeline
│   │   ├── report-generator/
│   │   │   ├── index.ts                 ◄── JSON, Markdown, SARIF report generators
│   │   │   └── deduplicator.ts          ◄── Fingerprint + neighbor-match dedup engine
│   │   ├── explanation-generator/
│   │   │   └── index.ts                 ◄── 16 Vietnamese explanation templates + LLM generator
│   │   ├── ci-integration/
│   │   │   └── index.ts                 ◄── GitHub PR comments, inline reviews, SARIF upload
│   │   ├── knowledge-updater/
│   │   │   ├── index.ts                 ◄── npm advisory + NVD CVE + OWASP blog crawlers
│   │   │   └── pattern-discovery.ts     ◄── Auto-generate Semgrep rules from LLM findings
│   │   ├── secret-masker.ts             ◄── SHA256 secret hashing before ALL API calls
│   │   └── context-extractor.ts         ◄── Function boundary + route + import analysis
│   ├── tools/
│   │   ├── semgrep-wrapper.ts           ◄── Semgrep CLI subprocess wrapper (+ sandbox isolation)
│   │   ├── llm-client.ts                ◄── Anthropic API client (retry, configurable model)
│   │   ├── diff-parser.ts              ◄── Git diff parser, file classification, priority routing
│   │   └── patch-validator.ts          ◄── 4-step validation: syntax + signature + comment + re-check
│   ├── rules/semgrep/
│   │   ├── owasp-top10/                 ◄── injection.yml, authentication.yml, error-handling.yml,
│   │   │                                  access-control.yml (4 files, 23 rules)
│   │   ├── crypto/                      ◄── crypto-misuse.yml (6 rules)
│   │   ├── secrets/                     ◄── secrets-detection.yml (5 rules)
│   │   ├── vibe-coder-patterns/         ◄── ai-generated-antipatterns.yml (9 rules)
│   │   ├── python/                      ◄── python-security.yml (8 rules)
│   │   ├── go/                          ◄── go-security.yml (7 rules)
│   │   ├── java/                        ◄── java-security.yml (8 rules)
│   │   └── php/                         ◄── php-security.yml (8 rules)
│   ├── prompts/
│   │   ├── vulnerability-analysis.md    ◄── LLM verification prompt template
│   │   ├── patch-generation.md          ◄── LLM patch generation prompt template
│   │   └── explanation-generation.md    ◄── Vietnamese educational explanation prompt
│   ├── cli.ts                           ◄── Commander.js CLI (scan, report, fix)
│   ├── index.ts                         ◄── Public API exports (28 named exports)
│   └── types.ts                         ◄── 20 TypeScript interfaces and type definitions
├── tests/
│   └── fixtures/
│       ├── vulnerable-samples/          ◄── 6 files, 33 intentional vulnerabilities
│       ├── clean-samples/               ◄── 2 files with secure patterns (zero findings expected)
│       └── secure-samples/              ◄── Expected patch output with SECURITY FIX comments
├── scripts/
│   ├── pre-commit.sh                    ◄── Bash pre-commit hook entry point
│   └── pre-commit.js                    ◄── JS pre-commit scan logic
├── .github/workflows/
│   └── security-guard.yml               ◄── CI workflow definition
├── action.yml                           ◄── GitHub Actions reusable action definition
├── Dockerfile                           ◄── Production Docker image (Node.js 20 + Semgrep)
├── CONTRIBUTING.md                      ◄── Development guide and contribution workflow
├── LICENSE                              ◄── MIT License
├── README.md                            ◄── You are here
└── package.json
```

---

## Secret Masking

Every LLM API call is preceded by SHA256-based secret masking. The security tool itself must never leak secrets:

```typescript
// Before sending code to Claude API:
const originalCode = `const jwtSecret = "super-secret-key-12345";`;

// After masking:
const maskedCode = `const jwtSecret = "MASKED_SECRET_a3f8c2e4b1d6";`;
//                                       ^-- SHA256 hash, not the real secret
```

Masking covers: API keys, JWT secrets, database credentials, AWS keys, and any string literal ≥ 32 characters that resembles a secret. The original values are never sent to external services.

---

## Knowledge System

The tool includes a self-learning knowledge system that:

1. **Crawls npm advisory database** — Checks 27 common ecosystem packages (express, jsonwebtoken, bcrypt, prisma, etc.) for known CVEs
2. **Monitors NVD (National Vulnerability Database)** — Queries for Node.js, Python, Express, Django, Flask, Spring, and Laravel CVEs published in the last 7 days
3. **Tracks OWASP updates** — Crawls the OWASP Top 10 project page for new entries
4. **Discovers new patterns** — When the LLM finds a vulnerability that Semgrep missed, it automatically extracts a candidate Semgrep rule and saves it for human review
5. **Auto-updates SECOND-KNOWLEDGE-BRAIN.md** — All intelligence is appended to the knowledge base with timestamps and source attribution

```typescript
import { runWeeklyUpdate } from 'vibe-security-guard';

// Run once
await runWeeklyUpdate();

// Or schedule weekly
import { scheduleWeeklyUpdate } from 'vibe-security-guard';
scheduleWeeklyUpdate(); // Runs every 7 days
```

---

## Patch Templates

For 7 common vulnerability patterns, the tool generates patches deterministically — no LLM call needed:

| Template | What It Fixes | How |
|------|------|------|
| **SQL Injection** | String concat → Parameterized query | `db.query('SELECT ... WHERE id = $1', [userId])` |
| **Weak Password Hash** | MD5/SHA1 → bcrypt | `await bcrypt.hash(password, 12)` |
| **Error Stack Exposure** | `err.stack` → Generic message | `res.status(500).json({ error: 'Internal server error' })` |
| **JWT Without Expiry** | Add `expiresIn` | `jwt.sign(payload, secret, { expiresIn: '15m' })` |
| **CORS Wildcard** | `*` → Environment-based allowlist | `cors({ origin: process.env.ALLOWED_ORIGINS?.split(',') ?? [] })` |
| **Insecure Random** | `Math.random()` → `crypto.randomUUID()` | Cryptographically secure replacement |
| **Command Injection** | `exec()` with template → `execFile()` with args | `execFile('convert', [filename, 'output.jpg'])` |

Every generated patch passes through a 4-step validator: syntax check, SECURITY FIX comment verification, function signature preservation check, and Semgrep re-scan.

---

## Finding Deduplication

The deduplication engine prevents the same vulnerability from appearing multiple times in reports when detected by both custom and official Semgrep rules:

- **Exact match**: SHA256 fingerprint of rule ID + file + line + code snippet
- **Neighbor match**: Same file, within ±2 lines, same OWASP category
- **Severity preservation**: Lower-severity duplicate is removed, higher-severity is kept

---

## Confidence Scoring

Before escalating a finding to the LLM, the tool computes a confidence score based on signal analysis:

**Strong signals (+weight):** `req.body`, `req.query`, `req.params`, `$_GET`, `$_POST`, `$_REQUEST`, `user.input` in the code path

**Weak signals (-weight):** `sanitize`, `validate`, `escape`, `DOMPurify`, `htmlspecialchars`, `parameteriz`, `prepared.statement` in the code path

**Rule-based bonuses:** CRITICAL rule IDs (+3), HIGH rule IDs (+1), Semgrep ERROR severity (+2)

Score ≥ 7 → HIGH confidence, ≥ 3 → MEDIUM confidence, < 3 → LOW confidence.

---

## Configuration

```bash
# .env file (optional — only needed for --mode full)
ANTHROPIC_API_KEY=sk-ant-api03-your-key-here
ANTHROPIC_MODEL=claude-sonnet-4-20250514
```

The tool works in `--mode fast` with zero configuration — no API keys required. Full mode requires an Anthropic API key.

---

## Development

```bash
git clone https://github.com/dungnotnull/vibe-security-guard-agent.git
cd vibe-security-guard-agent
npm install
npm run build        # Compile TypeScript
npm run typecheck    # Type checking only (no emit)
npm run lint         # ESLint
```

### Running from source

```bash
npm run build
node dist/cli.js scan --dir ./src --mode fast
```

---

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow, project structure, and guidelines for adding rules and patches.

---

## License

MIT — see [LICENSE](LICENSE) for full text.

---

<p align="center">
  <sub>Built for the AI-generated code era. Because "it works" is not the same as "it's secure".</sub>
</p>
