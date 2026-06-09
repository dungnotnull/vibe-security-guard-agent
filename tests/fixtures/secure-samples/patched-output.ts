import express from 'express';
import bcrypt from 'bcrypt';
import crypto from 'crypto';

const app = express();

// SECURITY FIX: Parameterized query prevents SQL injection
async function getUsers(db: any) {
  return db.query('SELECT id, email, name FROM users');
}

// SECURITY FIX: bcrypt with cost factor 12 for password hashing
async function hashUserPassword(password: string): Promise<string> {
  return bcrypt.hash(password, 12);
}

// SECURITY FIX: crypto.randomUUID() for secure random token
function generateSessionId(): string {
  return crypto.randomUUID();
}

// SECURITY FIX: Generic error message prevents stack trace exposure
function handleError(res: any, err: Error) {
  console.error('Request failed:', err.message);
  res.status(500).json({ error: 'An error occurred' });
}

// SECURITY FIX: JWT with proper expiry and explicit algorithm
function signToken(userId: string, secret: string): string {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: userId }, secret, {
    algorithm: 'HS256',
    expiresIn: '15m',
  });
}
