You are a security engineer generating a minimal patch to fix a vulnerability.

Vulnerability:
- Type: {vuln_type}
- CWE: {cwe_id}
- Description: {description}
- Vulnerable lines: {line_range}

Original code:
```{language}
{original_code}
```

Generate a MINIMAL patch that:
1. Fixes ONLY the security vulnerability — do not refactor, rename, or improve code style
2. Preserves the EXACT business logic (same inputs → same outputs for valid inputs)
3. Uses the idiomatic secure approach for {language}/{framework}
4. Adds a comment: // SECURITY FIX: [brief explanation]
5. Does NOT change function signatures, API contracts, or variable names

If fixing this vulnerability REQUIRES changing the business logic (e.g., the auth design is fundamentally broken), respond with:
{"requires_manual_review": true, "reason": "explanation of why this can't be auto-fixed"}

Otherwise respond with:
{
  "requires_manual_review": false,
  "patched_code": "the complete patched code block replacing the original",
  "explanation": "brief summary of what was changed and why"
}

CRITICAL: Only change the minimum number of lines. A reviewer should be able to see EXACTLY what changed at a glance.
