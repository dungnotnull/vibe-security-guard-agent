# PROJECT-detail.md — vibe-security-guard-agent

**Full Technical Specification**
Version: 1.0.0 | Last Updated: 2025-06
Status: Pre-Development → Design Finalized

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [The Vibe Coder Security Problem — Root Cause Analysis](#2-the-vibe-coder-security-problem--root-cause-analysis)
3. [Solution Architecture](#3-solution-architecture)
4. [Semgrep Rule Library — Custom Rules for AI-Generated Code](#4-semgrep-rule-library--custom-rules-for-ai-generated-code)
5. [LLM Semantic Analysis Engine](#5-llm-semantic-analysis-engine)
6. [Patch Generation System](#6-patch-generation-system)
7. [Finding Classification & Severity Model](#7-finding-classification--severity-model)
8. [CI/CD Integration](#8-cicd-integration)
9. [Educational Explanation System](#9-educational-explanation-system)
10. [Self-Learning Knowledge System](#10-self-learning-knowledge-system)
11. [Data Flow (E2E)](#11-data-flow-e2e)
12. [Performance Targets](#12-performance-targets)
13. [Risks & Mitigations](#13-risks--mitigations)
14. [Success Metrics](#14-success-metrics)

---

## 1. Project Overview

### 1.1 Name & Tagline
**vibe-security-guard-agent** — *"Tường lửa rà soát lỗ hổng bảo mật mã nguồn"*
The automated security engineer that reviews every line an AI writes — and fixes what it finds before attackers do.

### 1.2 Position in the Vibe Ecosystem

```
Code written by AI (Claude Code, Cursor, Copilot)
  ↓
vibe-production-readiness-agent (architecture layer enforcement)
  ↓
vibe-security-guard-agent (THIS — security vulnerability scanning)  ← Pre-commit / PR gate
  ↓
vibe-db-optimizer-agent (database performance)
  ↓
Production deployment
```

This agent is a **hard gate** — no code with CRITICAL or HIGH vulnerabilities passes to production without being addressed.

### 1.3 Why AI-Generated Code Has Specific Security Weaknesses

AI code generators have characteristic security blind spots:

| Pattern | Why AI Does It | Risk |
|---------|---------------|------|
| `db.query('SELECT * FROM users WHERE id = ' + req.params.id)` | "String concatenation is the simplest way to build a query" | SQL Injection |
| `console.log('JWT secret:', process.env.JWT_SECRET)` | "Logging helps with debugging" | Secret exposure |
| `const hash = md5(password)` | "MD5 is a hash function" | Weak cryptography |
| `res.json({ error: err.stack })` | "Return the error to help debugging" | Stack trace exposure |
| `eval(userInput)` | "eval is the quickest way to execute dynamic code" | Remote Code Execution |
| `password === req.body.password` | "Direct comparison works for checking" | Timing attack |

These aren't subtle bugs — they're mechanical anti-patterns with zero legitimate use cases in production code. A static scanner catches them perfectly.

---

## 2. The Vibe Coder Security Problem — Root Cause Analysis

### 2.1 The Three Failure Modes

**Failure Mode 1: "It Works" Bias**
AI generates code to a functional specification. "User can login" is the spec. The AI generates code where users CAN login. The SQL injection vulnerability doesn't affect the happy path — only when someone sends `' OR '1'='1` as the username.

**Failure Mode 2: Training Data Bias**
LLMs are trained on internet code. The internet contains vast amounts of insecure code — StackOverflow answers from 2012, tutorial code that prioritizes brevity over security, legacy code that was secure when written but isn't now.

**Failure Mode 3: No Execution Context**
The AI doesn't know the threat model. It doesn't know the app will be public-facing. It doesn't know the database contains financial data. It generates "the simplest thing that works" — which is often insecure by default.

### 2.2 The Specific Vulnerabilities We Target

**OWASP Top 10 2021 Coverage:**
- A01 Broken Access Control → Missing auth checks, IDOR patterns
- A02 Cryptographic Failures → Weak hashing, HTTP instead of HTTPS patterns, plaintext secrets
- A03 Injection → SQL, Command, LDAP injection patterns
- A04 Insecure Design → JWT algorithm confusion, broken auth flows
- A05 Security Misconfiguration → Debug endpoints in production, error message exposure
- A06 Vulnerable Components → Known vulnerable package versions (via NPM audit integration)
- A07 Auth & Session Failures → Insecure session management, predictable tokens
- A08 Software Integrity Failures → `eval()` patterns, unsafe deserialization
- A09 Logging & Monitoring Failures → Sensitive data in logs
- A10 SSRF → User-controlled URL fetching patterns

---

## 3. Solution Architecture

### 3.1 The Dual-Engine Pipeline

```
┌──────────────────────────────────────────────────────────────────────┐
│                      INPUT                                            │
│  Git diff  │  File list  │  Full repo  │  PR webhook  │  Staged files │
└─────────────────────────┬────────────────────────────────────────────┘
                          │
┌─────────────────────────▼────────────────────────────────────────────┐
│                   FILE ROUTER                                          │
│  • Detect language per file (from extension + shebang)               │
│  • Skip: node_modules, .git, lock files, binary files                │
│  • Prioritize: auth files, db files, api routes, config files        │
└─────────────────────────┬────────────────────────────────────────────┘
                          │
┌─────────────────────────▼────────────────────────────────────────────┐
│                ENGINE 1: SEMGREP SCAN (always runs)                   │
│                                                                        │
│  Rule sets:                                                           │
│  • semgrep-rules/owasp-top10 (official)                               │
│  • semgrep-rules/r2c-security-audit (official)                       │
│  • ./rules/semgrep/vibe-coder-patterns (custom)                      │
│  • ./rules/semgrep/secrets (custom, broader than defaults)           │
│  • ./rules/semgrep/crypto-misuse (custom)                            │
│                                                                        │
│  Output: SemgrepFinding[] (rule_id, file, line, severity, message)   │
│  Timing: < 5 seconds for typical project                              │
└─────────────────────────┬────────────────────────────────────────────┘
                          │
          ┌───────────────┴──────────────────────┐
          │ CRITICAL/HIGH findings?               │ MEDIUM/LOW/INFO only?
          ▼                                       ▼
┌─────────────────────────────────┐    ┌──────────────────────────────┐
│   ENGINE 2: LLM ANALYSIS        │    │  FAST PATH REPORT            │
│   (selective — only for C/H)    │    │  Use Semgrep rule's built-in │
│                                 │    │  remediation guidance        │
│   For each C/H finding:         │    │  No LLM call needed          │
│   • Extract code context        │    └──────────────────────────────┘
│   • Mask any secrets found      │
│   • Call Claude API             │
│   • Verify: real vulnerability? │
│   • Get: exploitation scenario  │
│   • Get: confidence level       │
└─────────────────────────┬───────┘
                          │
┌─────────────────────────▼────────────────────────────────────────────┐
│                    PATCH GENERATOR                                     │
│                                                                        │
│  For each VERIFIED finding:                                           │
│  • Generate minimal patch (LLM)                                      │
│  • Validate syntax (language-specific parser)                        │
│  • Add // SECURITY FIX: comments                                     │
│  • Flag REQUIRES_MANUAL_REVIEW when needed                           │
└─────────────────────────┬────────────────────────────────────────────┘
                          │
┌─────────────────────────▼────────────────────────────────────────────┐
│                   REPORT GENERATOR                                     │
│                                                                        │
│  • JSON report (machine-readable, for CI/CD)                         │
│  • Markdown report (human-readable, for PR comment)                  │
│  • SARIF report (GitHub Security tab integration)                    │
│  • Vietnamese educational explanations (for Vibe Coders)             │
└──────────────────────────────────────────────────────────────────────┘
```

### 3.2 Data Structures

```typescript
interface SecurityFinding {
  id: string;                          // Unique finding ID (for dedup)
  rule_id: string;                     // Semgrep rule or LLM-detected
  file: string;                        // Relative file path
  line_start: number;
  line_end: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  category: OwaspCategory;
  cwe_id: string;                      // e.g., "CWE-89" for SQL injection
  
  // What was found
  vulnerable_code: string;             // The actual vulnerable snippet
  message: string;                     // Machine description
  
  // Educational
  explanation_vi: {
    risk: string;                      // "Đây là lỗ hổng SQL Injection..."
    attack_scenario: string;           // "Kẻ tấn công có thể gửi..."
    fix_rationale: string;             // "Cách phòng thủ..."
  };
  
  // Fix
  patch?: SecurityPatch;
  requires_manual_review: boolean;
  manual_review_reason?: string;
  
  // Metadata
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  detected_by: 'semgrep' | 'llm' | 'both';
  false_positive_likelihood: 'LOW' | 'MEDIUM' | 'HIGH';
}

interface SecurityPatch {
  original_code: string;
  patched_code: string;
  diff: string;                        // Unified diff format
  changes_summary: string;             // Human-readable summary of changes
  safe_to_auto_apply: boolean;         // If true, CI can apply without human review
}

type OwaspCategory =
  | 'A01_BROKEN_ACCESS_CONTROL'
  | 'A02_CRYPTOGRAPHIC_FAILURES'
  | 'A03_INJECTION'
  | 'A04_INSECURE_DESIGN'
  | 'A05_SECURITY_MISCONFIGURATION'
  | 'A06_VULNERABLE_COMPONENTS'
  | 'A07_AUTH_SESSION_FAILURES'
  | 'A08_SOFTWARE_INTEGRITY_FAILURES'
  | 'A09_LOGGING_MONITORING_FAILURES'
  | 'A10_SSRF';
```

---

## 4. Semgrep Rule Library — Custom Rules for AI-Generated Code

### 4.1 Rule File Format

```yaml
# rules/semgrep/vibe-coder-patterns/sql-injection.yml
rules:
  - id: vibe-sql-injection-string-concat
    patterns:
      - pattern: |
          $DB.query("..." + $USER_INPUT)
      - pattern: |
          $DB.query(`...${$USER_INPUT}...`)
      - pattern: |
          $DB.execute("..." + $USER_INPUT)
    message: >
      SQL Injection: User input concatenated directly into SQL query.
      Use parameterized queries instead.
    languages: [javascript, typescript]
    severity: ERROR  # Maps to CRITICAL in our system
    metadata:
      cwe: CWE-89
      owasp: A03_2021
      fix: Use parameterized queries: db.query('SELECT * FROM users WHERE id = ?', [userId])
```

### 4.2 Complete Custom Rule Inventory

**File: `vibe-coder-patterns/authentication.yml`**
```yaml
rules:
  # JWT algorithm confusion attack
  - id: jwt-algorithm-none-allowed
    pattern: |
      jwt.verify($TOKEN, $SECRET, { algorithms: [..., "none", ...] })
    severity: ERROR
    message: JWT 'none' algorithm allows signature bypass

  # JWT secret hardcoded
  - id: jwt-hardcoded-secret
    patterns:
      - pattern: jwt.sign($PAYLOAD, "...")
      - pattern: jwt.verify($TOKEN, "...")
    severity: ERROR
    message: JWT secret is hardcoded in source code

  # Weak JWT secret from env without validation
  - id: jwt-secret-no-length-check
    pattern: |
      jwt.sign($P, process.env.$ENV_VAR)
    severity: WARNING
    message: JWT secret from environment variable without minimum length validation

  # Timing-safe comparison missing
  - id: password-timing-unsafe-compare
    patterns:
      - pattern: $PASSWORD === $STORED
      - pattern: $PASSWORD == $STORED
    pattern-inside: |
      function $FUNC(..., $PASSWORD, ...) { ... }
    severity: WARNING
    message: Use timing-safe comparison (crypto.timingSafeEqual) for passwords/tokens
```

**File: `vibe-coder-patterns/crypto-misuse.yml`**
```yaml
rules:
  # Weak hashing for passwords
  - id: password-hashed-with-md5
    patterns:
      - pattern: md5($PASSWORD)
      - pattern: crypto.createHash("md5").update($PASSWORD)
      - pattern: crypto.createHash("sha1").update($PASSWORD)
      - pattern: crypto.createHash("sha256").update($PASSWORD)
    message: >
      Do not hash passwords with MD5, SHA1, or SHA256.
      Use bcrypt, argon2, or scrypt which are designed for password hashing.
    severity: ERROR
    metadata:
      cwe: CWE-327
      fix: |
        import bcrypt from 'bcrypt';
        const hash = await bcrypt.hash(password, 12);
        const isValid = await bcrypt.compare(attempt, hash);

  # Plaintext password storage (no hashing at all)
  - id: password-stored-plaintext
    pattern: |
      $USER.password = $REQ.body.password
    severity: ERROR
    message: Password stored without hashing

  # Insecure random for security-critical operations
  - id: math-random-security-sensitive
    patterns:
      - pattern: Math.random()
    pattern-inside: |
      function $FUNC(...) {
        ...
        $TOKEN = ...
        ...
      }
    severity: WARNING
    message: >
      Math.random() is not cryptographically secure.
      Use crypto.randomBytes() or crypto.randomUUID() for tokens.

  # Weak AES key size
  - id: aes-weak-key
    pattern: |
      crypto.createCipheriv("aes-128-ecb", ...)
    severity: WARNING
    message: AES-128-ECB is weak. Use AES-256-GCM.
```

**File: `secrets-detection.yml`**
```yaml
rules:
  # AWS keys
  - id: hardcoded-aws-key
    pattern: $X = "AKIA..."
    severity: ERROR

  # Generic API key patterns
  - id: hardcoded-api-key
    patterns:
      - pattern: apiKey = "sk-..."
      - pattern: api_key = "..."
      - pattern: $X.api_key = "..."
    severity: ERROR

  # JWT secret in code
  - id: hardcoded-jwt-secret
    patterns:
      - pattern: jwtSecret = "..."
      - pattern: JWT_SECRET = "..."
      - pattern: secret = "..."
    pattern-inside: |
      jwt.sign(...)
    severity: ERROR
    message: JWT secret hardcoded. Use environment variables.

  # Database credentials
  - id: hardcoded-db-credentials
    pattern: |
      $DB = new $DRIVER({
        password: "...",
        ...
      })
    severity: ERROR
```

**File: `owasp-top10/injection.yml`**
```yaml
rules:
  # SQL Injection - string template literals
  - id: sql-injection-template-literal
    pattern: |
      `SELECT * FROM $TABLE WHERE ... ${$USER_INPUT}...`
    severity: ERROR

  # Command injection
  - id: command-injection-exec
    patterns:
      - pattern: exec($USER_INPUT)
      - pattern: exec(`...$USER_INPUT...`)
      - pattern: execSync($USER_INPUT)
      - pattern: spawn("sh", ["-c", $USER_INPUT])
    severity: ERROR
    message: Command injection via unsanitized user input in shell command

  # SSRF - user-controlled URL
  - id: ssrf-user-controlled-url
    patterns:
      - pattern: fetch($REQ.body.$URL)
      - pattern: fetch($REQ.query.$URL)
      - pattern: axios.get($REQ.body.$URL)
      - pattern: axios.get($REQ.query.$URL)
    severity: ERROR
    message: SSRF risk - user controls the URL being fetched internally
```

**File: `owasp-top10/error-handling.yml`**
```yaml
rules:
  # Stack trace exposed to client
  - id: error-stack-exposed
    patterns:
      - pattern: res.json({ error: $ERR.stack })
      - pattern: res.send($ERR.stack)
      - pattern: res.json({ error: $ERR.message, stack: $ERR.stack })
    severity: WARNING
    message: Stack trace exposed to HTTP client — reveals internal implementation

  # Generic error object exposed
  - id: error-object-exposed
    pattern: res.json($ERR)
    severity: WARNING
    message: Raw Error object returned to client may expose sensitive information

  # Sensitive data in console.log
  - id: sensitive-data-logged
    patterns:
      - pattern: console.log("...", $PASSWORD)
      - pattern: console.log("...", $TOKEN)
      - pattern: console.log("...", $SECRET)
      - pattern: console.log(process.env.$SECRET_VAR)
    severity: WARNING
    message: Sensitive data (password/token/secret) written to logs
```

**File: `owasp-top10/insecure-eval.yml`**
```yaml
rules:
  # eval with any user-controlled input
  - id: eval-user-input
    patterns:
      - pattern: eval($REQ.body.$X)
      - pattern: eval($REQ.query.$X)
      - pattern: eval($REQ.params.$X)
      - pattern: new Function($REQ.body.$X)
    severity: ERROR
    message: Remote Code Execution via eval() with user-controlled input
```

### 4.3 Vibe-Coder-Specific Patterns

These patterns match code that AI generators commonly produce:

```yaml
# rules/semgrep/vibe-coder-patterns/ai-generated-antipatterns.yml
rules:
  # AI often generates: comparing passwords with === 
  - id: vibe-password-direct-compare
    pattern: |
      if ($STORED_PASS === $INPUT_PASS) {
        ...
      }
    severity: HIGH
    message: Direct password comparison. Use bcrypt.compare() instead.

  # AI often generates: return all user fields including password
  - id: vibe-password-in-response
    patterns:
      - pattern: res.json($USER)
      - pattern: res.send($USER)
    pattern-where:
      - metavariable-pattern:
          metavariable: $USER
          pattern: |
            { ..., password: ..., ... }
    severity: HIGH
    message: User object with password field returned in HTTP response

  # AI often generates: default JWT expiry of "never"
  - id: vibe-jwt-no-expiry
    pattern: |
      jwt.sign($PAYLOAD, $SECRET)
    pattern-not: |
      jwt.sign($PAYLOAD, $SECRET, { ..., expiresIn: ..., ... })
    severity: MEDIUM
    message: JWT created without expiry time — tokens never expire

  # AI often generates: CORS allow all origins
  - id: vibe-cors-wildcard
    patterns:
      - pattern: cors({ origin: "*" })
      - pattern: res.setHeader("Access-Control-Allow-Origin", "*")
    severity: MEDIUM
    message: CORS configured to allow all origins — restrict to known domains

  # AI often generates: HTTP basic auth in plaintext
  - id: vibe-basic-auth-insecure
    pattern: |
      if ($REQ.headers.authorization === "Basic " + btoa($USER + ":" + $PASS)) {
        ...
      }
    severity: HIGH
    message: Basic auth credentials compared without timing-safe comparison
```

---

## 5. LLM Semantic Analysis Engine

### 5.1 Context Extraction Strategy

For accurate LLM analysis, context matters more than just the vulnerable line:

```typescript
function extractAnalysisContext(
  finding: SemgrepFinding,
  fileContent: string
): string {
  const lines = fileContent.split('\n');
  const vulnerableLine = finding.line;
  
  // Get imports (critical for understanding library behaviors)
  const imports = lines
    .slice(0, 30)
    .filter(l => l.match(/^import|^require|^const .* = require/))
    .join('\n');
  
  // Get the full function containing the vulnerability
  const functionStart = findFunctionStart(lines, vulnerableLine);
  const functionEnd = findFunctionEnd(lines, functionStart);
  const functionCode = lines.slice(functionStart, functionEnd).join('\n');
  
  // Get surrounding route/middleware context
  const routeContext = extractRouteContext(lines, vulnerableLine);
  
  return `
IMPORTS:
${imports}

ROUTE/MIDDLEWARE CONTEXT:
${routeContext}

VULNERABLE FUNCTION (lines ${functionStart}-${functionEnd}):
${functionCode}

VULNERABLE LINE: ${vulnerableLine}
`;
}
```

### 5.2 Secret Masking Before API Calls

CRITICAL: Never send actual secrets to the API when analyzing secret-exposure findings:

```typescript
function maskSecretsBeforeAPICall(code: string): { masked: string; mapping: Map<string, string> } {
  const mapping = new Map<string, string>();
  let masked = code;
  
  // Mask what look like actual secret values (long random strings)
  const secretPattern = /(['"`])([A-Za-z0-9+/]{32,})(['"`])/g;
  masked = masked.replace(secretPattern, (match, q1, secret, q2) => {
    const placeholder = `MASKED_SECRET_${mapping.size + 1}`;
    mapping.set(placeholder, secret);
    return `${q1}${placeholder}${q2}`;
  });
  
  // Mask .env values if file is loaded directly
  masked = masked.replace(/process\.env\.[A-Z_]+/g, (match) => {
    return match;  // Keep env var references — they're not the secret itself
  });
  
  return { masked, mapping };
}
```

### 5.3 LLM Verification of Semgrep Findings

Semgrep can produce false positives. LLM verification step:

```typescript
async function verifyFinding(
  finding: SemgrepFinding,
  context: string
): Promise<VerificationResult> {
  
  const prompt = `
Semgrep flagged this code with rule "${finding.rule_id}":

Code context:
${context}

The flagged line is: ${finding.vulnerable_code}

Question: Is this actually a security vulnerability, or is it a false positive?

Consider:
1. Is the flagged input actually user-controlled, or is it a trusted internal value?
2. Is there sanitization/validation happening before the flagged operation that neutralizes the risk?
3. What would an attacker actually need to do to exploit this?

Answer: {"is_real_vulnerability": boolean, "confidence": "HIGH"|"MEDIUM"|"LOW", "reasoning": "..."}
If false positive: {"is_real_vulnerability": false, "false_positive_reason": "..."}
`;
  
  const response = await llmClient.complete(prompt, { temperature: 0.1 });
  return parseVerificationResponse(response);
}
```

---

## 6. Patch Generation System

### 6.1 Patch Templates (for common vulnerabilities)

Fast path: for the most common findings, use pre-built templates rather than LLM:

```typescript
const PATCH_TEMPLATES = {
  
  'sql-injection-string-concat': {
    pattern: /db\.(query|execute)\(`[^`]*\$\{([^}]+)\}[^`]*`\)/g,
    fix: (match: string, method: string, variable: string) => {
      // Extract the query and parameterize it
      const query = extractQueryTemplate(match);
      return `db.${method}('${query}', [${variable}])`;
    },
    comment: '// SECURITY FIX: Parameterized query prevents SQL injection',
  },
  
  'password-hashed-with-md5': {
    addImport: "import bcrypt from 'bcrypt';",
    replacements: [
      {
        from: /md5\((\w+)\)/g,
        to: 'await bcrypt.hash($1, 12)',
        comment: '// SECURITY FIX: bcrypt with cost factor 12 for password hashing',
      }
    ],
  },
  
  'error-stack-exposed': {
    from: /res\.json\(\{[^}]*stack:[^}]*\}\)/g,
    to: "res.status(500).json({ error: 'Internal server error' })",
    comment: '// SECURITY FIX: Generic error message prevents stack trace exposure',
  },
  
  'jwt-no-expiry': {
    from: /jwt\.sign\(([^,]+),\s*([^,)]+)\)/g,
    to: "jwt.sign($1, $2, { expiresIn: '15m' })",
    comment: '// SECURITY FIX: JWT tokens expire after 15 minutes',
  },
  
  'cors-wildcard': {
    from: /cors\(\{\s*origin:\s*['"]\*['"]\s*\}\)/g,
    to: "cors({ origin: process.env.ALLOWED_ORIGINS?.split(',') ?? [] })",
    comment: '// SECURITY FIX: CORS restricted to allowlist. Set ALLOWED_ORIGINS env var.',
  },
  
  'math-random-security': {
    from: /Math\.random\(\)/g,
    to: 'crypto.randomUUID()',
    addImport: "import crypto from 'crypto';",
    comment: '// SECURITY FIX: crypto.randomUUID() is cryptographically secure',
  },
};
```

### 6.2 LLM Patch Generation (for complex cases)

```typescript
async function generateLLMPatch(
  finding: SecurityFinding,
  fileContent: string
): Promise<SecurityPatch | { requires_manual_review: true; reason: string }> {
  
  const context = extractAnalysisContext(finding, fileContent);
  const { masked: maskedContext } = maskSecretsBeforeAPICall(context);
  
  const response = await llmClient.complete(
    PATCH_GENERATION_PROMPT.replace('{code_context}', maskedContext)
      .replace('{vuln_type}', finding.category)
      .replace('{cwe_id}', finding.cwe_id)
      .replace('{line_range}', `${finding.line_start}-${finding.line_end}`),
    { temperature: 0.1 }
  );
  
  const patchResult = parsePatchResponse(response);
  
  if ('requires_manual_review' in patchResult) {
    return patchResult;
  }
  
  // Validate generated patch
  const syntaxValid = await validatePatchSyntax(
    patchResult.patched_code, 
    finding.file
  );
  
  if (!syntaxValid) {
    return { requires_manual_review: true, reason: 'Generated patch has syntax errors' };
  }
  
  // Verify the patch actually removes the vulnerability
  const stillVulnerable = await verifySemgrepStillFinds(
    patchResult.patched_code,
    finding.rule_id
  );
  
  if (stillVulnerable) {
    return { requires_manual_review: true, reason: 'Generated patch does not fix the vulnerability' };
  }
  
  return {
    original_code: extractVulnerableSection(fileContent, finding),
    patched_code: patchResult.patched_code,
    diff: generateUnifiedDiff(fileContent, patchResult.patched_code),
    changes_summary: patchResult.explanation,
    safe_to_auto_apply: finding.severity === 'MEDIUM',
  };
}
```

### 6.3 Patch Validation Pipeline

```typescript
async function validatePatch(patch: SecurityPatch, language: string): Promise<ValidationResult> {
  
  // Step 1: Syntax validation
  const syntaxErrors = await checkSyntax(patch.patched_code, language);
  if (syntaxErrors.length > 0) {
    return { valid: false, reason: `Syntax errors: ${syntaxErrors.join(', ')}` };
  }
  
  // Step 2: Business logic preservation check
  // The patch should not change function signatures or return types
  const originalSignatures = extractFunctionSignatures(patch.original_code);
  const patchedSignatures = extractFunctionSignatures(patch.patched_code);
  
  const signatureChanges = diff(originalSignatures, patchedSignatures);
  if (signatureChanges.length > 0) {
    return { 
      valid: false, 
      reason: 'Patch changes function signatures — requires manual review',
      auto_fix: false 
    };
  }
  
  // Step 3: Verify SECURITY FIX comment is present
  if (!patch.patched_code.includes('// SECURITY FIX:')) {
    return { valid: false, reason: 'Missing SECURITY FIX comment' };
  }
  
  // Step 4: Re-run Semgrep on patched code to confirm fix works
  const postPatchFindings = await runSemgrepOnCode(patch.patched_code, language);
  const originalFindingStillPresent = postPatchFindings.some(
    f => f.rule_id === patch.originalFindingRuleId
  );
  
  if (originalFindingStillPresent) {
    return { valid: false, reason: 'Patch does not eliminate the original finding' };
  }
  
  return { valid: true };
}
```

---

## 7. Finding Classification & Severity Model

### 7.1 Severity Matrix

| Severity | Criteria | Examples | CI Action |
|----------|---------|---------|-----------|
| CRITICAL | Can lead to data breach, RCE, or complete auth bypass. Exploitable without authentication. | SQL injection on public endpoint, hardcoded admin credentials, eval(userInput), JWT `alg:none` | Block merge, alert team lead |
| HIGH | Significant security risk, exploitable with normal user access. | Weak password hashing (MD5), missing auth on sensitive endpoint, SSRF, command injection | Block merge |
| MEDIUM | Security risk but requires specific conditions or prior access. | JWT without expiry, CORS wildcard, sensitive data in logs, timing-unsafe comparison | Warning, non-blocking |
| LOW | Minor security improvement, no immediate exploitation path. | Generic error messages, minor info disclosure | Advisory comment |
| INFO | Security best practice, not a vulnerability. | Missing security headers, verbose logging | Report only |

### 7.2 Vulnerability → Severity Mapping

```typescript
const SEVERITY_MAP: Record<string, Severity> = {
  // CRITICAL
  'CWE-89-sql-injection':          'CRITICAL',
  'CWE-78-command-injection':      'CRITICAL',
  'CWE-94-code-injection-eval':    'CRITICAL',
  'CWE-798-hardcoded-credentials': 'CRITICAL',
  'CWE-287-jwt-alg-none':          'CRITICAL',
  'CWE-352-csrf-missing':          'CRITICAL',
  
  // HIGH
  'CWE-327-weak-password-hash':    'HIGH',
  'CWE-306-missing-auth':          'HIGH',
  'CWE-918-ssrf':                  'HIGH',
  'CWE-522-plaintext-password':    'HIGH',
  'CWE-639-idor':                  'HIGH',
  'CWE-330-insecure-random':       'HIGH',
  
  // MEDIUM
  'CWE-613-jwt-no-expiry':         'MEDIUM',
  'CWE-614-cors-wildcard':         'MEDIUM',
  'CWE-209-error-stack-exposed':   'MEDIUM',
  'CWE-532-sensitive-data-logs':   'MEDIUM',
  'CWE-208-timing-attack':         'MEDIUM',
  
  // LOW
  'CWE-116-missing-output-encode': 'LOW',
  'CWE-693-missing-headers':       'LOW',
};
```

---

## 8. CI/CD Integration

### 8.1 GitHub Actions Workflow

```yaml
# .github/workflows/security-guard.yml
name: Security Guard
on:
  pull_request:
    types: [opened, synchronize]
  push:
    branches: [main, develop]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
      pull-requests: write
      contents: read
    
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # Need full history for diff

      - name: Run vibe-security-guard
        uses: vibe-security-guard/action@v1
        with:
          anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
          scan-mode: diff           # Only scan changed files in PR
          fail-on: 'CRITICAL,HIGH'  # Block on CRITICAL and HIGH
          post-pr-comment: true     # Post findings as PR review
          upload-sarif: true        # Upload to GitHub Security tab
          generate-patches: true    # Suggest fixes inline
        
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: security-report.sarif
```

### 8.2 Pre-commit Hook

```bash
#!/bin/sh
# .git/hooks/pre-commit

echo "🔒 Running security scan on staged files..."

# Get list of staged files
STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM)

if [ -z "$STAGED_FILES" ]; then
  exit 0
fi

# Run security guard on staged files
npx vibe-security-guard scan \
  --files "$STAGED_FILES" \
  --mode fast \          # Semgrep only, no LLM (for speed)
  --fail-on CRITICAL

EXIT_CODE=$?

if [ $EXIT_CODE -ne 0 ]; then
  echo "❌ Security scan found CRITICAL vulnerabilities. Fix before committing."
  echo "   Run: npx vibe-security-guard report --last-scan"
  exit 1
fi

echo "✅ Security scan passed."
exit 0
```

### 8.3 Exit Codes

```typescript
enum ExitCode {
  CLEAN = 0,                    // No findings
  INFO_ONLY = 0,                // Only INFORMATIONAL findings
  LOW_WARNINGS = 0,             // Only LOW findings
  MEDIUM_WARNINGS = 1,          // MEDIUM findings present (non-blocking by default)
  HIGH_FOUND = 2,               // HIGH findings (blocking)
  CRITICAL_FOUND = 3,           // CRITICAL findings (blocking + alert)
  SCAN_ERROR = 4,               // Scan itself failed
}
```

---

## 9. Educational Explanation System

### 9.1 Vietnamese Explanation Template

Every finding includes a Vietnamese explanation for Vibe Coders:

```typescript
function generateVietnameseExplanation(finding: SecurityFinding): ExplanationVI {
  
  const templates = {
    'sql-injection': {
      risk: `🔴 Lỗi SQL Injection: Code đang ghép nối trực tiếp dữ liệu từ người dùng vào câu truy vấn SQL.`,
      attack: `Kẻ tấn công có thể gửi: username = "' OR '1'='1" để đăng nhập không cần mật khẩu, hoặc "'; DROP TABLE users;--" để xóa toàn bộ dữ liệu người dùng.`,
      fix: `Dùng parameterized queries: db.query('SELECT * FROM users WHERE id = ?', [userId]). Chuỗi ? được thư viện database tự động escape, kẻ tấn công không thể thay đổi cấu trúc câu lệnh SQL.`,
    },
    
    'weak-password-hash': {
      risk: `🔴 Mật khẩu được hash bằng MD5/SHA1: Đây là thuật toán hash không an toàn cho mật khẩu.`,
      attack: `MD5 và SHA1 có thể bị brute-force trong vài giây với GPU hiện đại. Nếu database bị lộ, kẻ tấn công có thể crack được mật khẩu của tất cả người dùng trong vài giờ.`,
      fix: `Dùng bcrypt với cost factor 12: const hash = await bcrypt.hash(password, 12). bcrypt có salt ngẫu nhiên và được thiết kế để chậm — khiến brute-force không khả thi.`,
    },
    
    'hardcoded-jwt-secret': {
      risk: `🔴 JWT secret bị hard-code trong source code: Bất kỳ ai có thể đọc source code đều có thể ký JWT hợp lệ.`,
      attack: `Nếu repo là public, hoặc có developer nghỉ việc với quyền truy cập code, kẻ tấn công có thể tạo JWT với bất kỳ userId nào và đăng nhập như mọi user trong hệ thống.`,
      fix: `Chuyển sang environment variable: process.env.JWT_SECRET. Đảm bảo secret dài ít nhất 256 bit (32 bytes ngẫu nhiên). Không bao giờ commit secret vào git.`,
    },
    
    'error-stack-exposed': {
      risk: `🟠 Stack trace trả về cho client: Lộ thông tin về kiến trúc nội bộ của ứng dụng.`,
      attack: `Stack trace tiết lộ: tên file, số dòng, framework đang dùng, thư mục cài đặt. Kẻ tấn công dùng thông tin này để tìm lỗ hổng cụ thể cho framework/version đó.`,
      fix: `Trả về lỗi chung: res.status(500).json({ error: 'Internal server error' }). Log chi tiết lỗi ở phía server (với correlation ID để debug), không trả về cho client.`,
    },
    
    'eval-user-input': {
      risk: `🔴 eval() với dữ liệu từ người dùng: Đây là lỗ hổng Remote Code Execution (RCE) nghiêm trọng nhất.`,
      attack: `Kẻ tấn công gửi: require('child_process').execSync('cat /etc/passwd').toString() — thực thi lệnh tùy ý trên server.`,
      fix: `Không bao giờ dùng eval() với input từ người dùng. Tìm cách thay thế an toàn: JSON.parse() cho JSON, switch/map cho dynamic behavior.`,
    },
    
    'missing-auth': {
      risk: `🔴 Endpoint nhạy cảm không có xác thực: Bất kỳ ai cũng có thể truy cập.`,
      attack: `Kẻ tấn công có thể gọi trực tiếp endpoint này mà không cần login để đọc/sửa/xóa dữ liệu của tất cả người dùng.`,
      fix: `Thêm middleware xác thực trước route handler: router.get('/admin/users', authMiddleware, async (req, res) => {...})`,
    },
  };
  
  return templates[finding.rule_id] ?? generateGenericExplanation(finding);
}
```

### 9.2 PR Comment Format

```markdown
## 🔒 Security Guard Report

**Scan Summary**: Found 2 CRITICAL, 1 HIGH, 3 MEDIUM findings in this PR.
**Files scanned**: 7 changed files | **Scan time**: 4.2s

---

### 🔴 CRITICAL — SQL Injection
**File**: `src/api/users.ts`, Lines 45-47
**CWE**: CWE-89 | **OWASP**: A03:2021-Injection

**Vulnerable code**:
```typescript
const user = await db.query(`SELECT * FROM users WHERE email = '${req.body.email}'`);
```

**Rủi ro**: Code đang ghép nối trực tiếp email từ form vào SQL query.

**Kẻ tấn công có thể**: Gửi `' OR '1'='1'; --` để đăng nhập không cần mật khẩu, hoặc `'; DROP TABLE users;--` để xóa toàn bộ dữ liệu.

**Suggested fix**:
```typescript
// SECURITY FIX: Parameterized query prevents SQL injection
const user = await db.query('SELECT * FROM users WHERE email = $1', [req.body.email]);
```

<details>
<summary>Apply this fix automatically?</summary>

Click "Approve" to apply this patch to your branch.
</details>

---

### 🔴 CRITICAL — Hardcoded JWT Secret
**File**: `src/middleware/auth.ts`, Line 3

...
```

---

## 10. Self-Learning Knowledge System

### 10.1 CVE Intelligence Feed

```typescript
// Weekly: check npm advisory database for new CVEs in common packages
async function crawlNpmAdvisories(): Promise<CVEEntry[]> {
  const response = await fetch('https://registry.npmjs.org/-/npm/v1/security/advisories');
  // Filter for: express, jsonwebtoken, bcrypt, prisma, mysql2, pg, mongoose, etc.
  // Add to SECOND-KNOWLEDGE-BRAIN.md with detection rule suggestions
}

// OWASP Top 10 updates
async function crawlOWASP(): Promise<void> {
  // owasp.org/www-project-top-ten/ release notes
  // Update severity mappings if OWASP categories change
}
```

### 10.2 New Pattern Discovery Loop

When LLM finds a vulnerability that Semgrep didn't catch:
1. Extract the pattern as a candidate Semgrep rule
2. Test on 5 known-safe examples (should not fire)
3. Test on 5 known-vulnerable examples (should fire)
4. If tests pass: add to `rules/semgrep/discovered/` for manual review
5. After human review: promote to main rule library

---

## 11. Data Flow (E2E)

### 11.1 PR Scan Flow

```
PR opened: 7 changed files, 340 additions
  ↓
File router: filter out package-lock.json, .md files, test files with no routes
  → 4 files to scan: users.ts, auth.ts, products.ts, db.ts
  ↓
Semgrep scan (parallel, 4 files):
  ├── users.ts: SQL injection line 45 (CRITICAL), error stack line 78 (MEDIUM)
  ├── auth.ts: hardcoded JWT secret line 3 (CRITICAL), JWT no expiry line 22 (MEDIUM)
  ├── products.ts: md5 password hash line 15 (HIGH)
  └── db.ts: clean
  ↓
LLM analysis (CRITICAL/HIGH only — 3 findings):
  ├── SQL injection: VERIFIED, confidence HIGH, exploitation scenario: "' OR '1'='1"
  ├── Hardcoded JWT: VERIFIED, confidence HIGH, exploitation: forge any user token
  └── MD5 hash: VERIFIED, confidence HIGH, exploitation: rainbow table attack
  ↓
Patch generation:
  ├── SQL injection: template patch generated, validated, syntax OK ✓
  ├── JWT secret: manual review required (env setup needed, not just code change)
  └── MD5 hash: bcrypt patch generated, validated ✓
  ↓
Report: 2 CRITICAL, 1 HIGH, 2 MEDIUM
CI result: ❌ BLOCKED (CRITICAL findings)
PR comment: posted with all findings + suggested patches
SARIF: uploaded to GitHub Security tab
```

---

## 12. Performance Targets

| Metric | Target |
|--------|--------|
| Semgrep scan (100 files) | < 10 seconds |
| Semgrep scan (per-file) | < 200ms |
| LLM analysis per finding | < 5 seconds |
| Patch generation per finding | < 8 seconds |
| Total PR scan (typical 10 changed files) | < 30 seconds |
| False positive rate (CRITICAL/HIGH) | < 5% |
| False negative rate (known vulnerabilities) | < 2% |
| Patch syntax validity | 100% (validator rejects bad patches) |
| Patch business logic preservation | 100% (signature checks) |

---

## 13. Risks & Mitigations

| Risk | Probability | Impact | Mitigation |
|------|------------|--------|-----------|
| LLM generates patch that breaks functionality | Medium | High | Signature preservation check; no auto-apply for HIGH/CRITICAL; human approval required |
| False positive rate alienates developers | Medium | High | LLM verification step reduces Semgrep FPs; findings require exploitation scenario |
| Secrets extracted from code sent to API | Low | Critical | Secret masking before ALL API calls; audit of what's sent |
| Developers disable the tool (alert fatigue) | Medium | High | Strict severity thresholds; CRITICAL/HIGH only block CI; LOW/INFO never block |
| Semgrep misses novel vulnerability patterns | Medium | High | LLM deep scan for high-risk files (auth, db, api routes); pattern discovery loop |
| Patch validation passes but patch is still wrong | Low | High | Re-run Semgrep on patched code; human review for CRITICAL |
| Performance: 1000-file monorepo takes too long | Low | Medium | Scope scan to diff only; parallel Semgrep execution; rule set optimization |

---

## 14. Success Metrics

### Technical KPIs
- [ ] Detection rate ≥ 98% on OWASP Top 10 test suite
- [ ] False positive rate ≤ 5% on clean production codebases
- [ ] Patch validity: 100% of patches pass syntax validation
- [ ] Patch correctness: 100% of patches eliminate the finding they target

### Developer Experience KPIs
- [ ] Scan completes in < 30 seconds for typical PR (≤ 20 changed files)
- [ ] Developer comprehension: "I understood the risk" ≥ 4/5 on explanation quality survey
- [ ] Low alert fatigue: Vibe Coders resolve ≥ 80% of findings (not just marking as dismissed)

### Security Coverage KPIs
- [ ] All OWASP Top 10 2021 categories have at least 3 Semgrep rules
- [ ] 50+ custom rules in vibe-coder-patterns (AI-generated code specific)
- [ ] Weekly CVE feed updates KB within 48 hours of publication

---

*End of PROJECT-detail.md*
