#!/bin/sh
# pre-commit hook for vibe-security-guard
# Install: cp scripts/pre-commit.sh .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit

STAGED_FILES=$(git diff --cached --name-only --diff-filter=ACM 2>/dev/null)

if [ -z "$STAGED_FILES" ]; then
  exit 0
fi

echo "🔒 Running security scan on staged files..."

node scripts/pre-commit.js

exit $?
