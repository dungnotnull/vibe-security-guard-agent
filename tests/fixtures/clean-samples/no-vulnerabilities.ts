import express from 'express';
import bcrypt from 'bcrypt';
import crypto from 'crypto';

const app = express();

// This is legitimate code with NO security vulnerabilities
// It should produce ZERO findings

// Uses parameterized queries correctly
async function getUsers(db: any) {
  return db.query('SELECT id, email, name FROM users');
}

// Uses bcrypt for passwords
async function hashUserPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

// Uses crypto.randomUUID for tokens
function generateSessionId(): string {
  return crypto.randomUUID();
}

// Proper error handling — no stack traces exposed
function handleError(res: any, err: Error) {
  console.error('Request failed:', err.message);
  res.status(500).json({ error: 'An error occurred' });
}

// JWT with proper config
function signToken(userId: string, secret: string): string {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: userId }, secret, {
    algorithm: 'HS256',
    expiresIn: '15m',
  });
}

// Safe file path resolution
function resolvePath(base: string, filename: string): string {
  const path = require('path');
  const resolved = path.resolve(base, filename);
  if (!resolved.startsWith(base)) {
    throw new Error('Path traversal detected');
  }
  return resolved;
}

// Uses environment variables, no hardcoded secrets
function getConfig() {
  return {
    dbUrl: process.env.DATABASE_URL,
    jwtSecret: process.env.JWT_SECRET,
    apiKey: process.env.API_KEY,
  };
}
