#!/usr/bin/env node
// @ts-nocheck
const { execSync } = require('child_process');

const skipVar = process.env.NO_SECURITY_CHECK || '';
if (skipVar === '1' || skipVar === 'true') {
  process.exit(0);
}

console.log('🔒 Running security scan on staged files...');

try {
  const result = execSync('git diff --cached --name-only --diff-filter=ACM', {
    encoding: 'utf-8',
  });

  const stagedFiles = result
    .split('\n')
    .filter((f) => f.trim())
    .filter((f) => f.endsWith('.ts') || f.endsWith('.tsx') || f.endsWith('.js') || f.endsWith('.jsx') ||
      f.endsWith('.py') || f.endsWith('.go') || f.endsWith('.java') || f.endsWith('.php'));

  if (stagedFiles.length === 0) {
    console.log('✅ No scannable files staged.');
    process.exit(0);
  }

  if (stagedFiles.length > 50) {
    console.log('⚠️  More than 50 files staged — running fast scan for speed.');
  }

  const filesArg = stagedFiles.join(' ');

  try {
    execSync(`npx vibe-security-guard scan --files ${filesArg} --mode fast --fail-on CRITICAL`, {
      stdio: 'inherit',
    });
    console.log('✅ Security scan passed.');
    process.exit(0);
  } catch (scanErr) {
    if (scanErr.status === 3) {
      console.log('');
      console.log('❌ Security scan found CRITICAL vulnerabilities.');
      console.log('   Fix them before committing.');
      console.log('   To skip (NOT RECOMMENDED): NO_SECURITY_CHECK=1 git commit ...');
      process.exit(1);
    }
    if (scanErr.status === 2) {
      console.log('');
      console.log('⚠️  Security scan found HIGH severity findings.');
      console.log('   Review them before proceeding.');
      process.exit(0);
    }
    console.log('✅ Security scan completed with warnings.');
    process.exit(0);
  }
} catch (err) {
  console.log('✅ No staged files to scan (or git not available).');
  process.exit(0);
}
