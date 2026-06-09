import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';

const app = express();

// SECURE: Parameterized queries — no SQL injection
app.get('/api/users/:id', async (req, res) => {
  const user = await db.query('SELECT * FROM users WHERE id = $1', [
    req.params.id,
  ]);
  res.json(user);
});

// SECURE: bcrypt password hashing
async function createUser(req: any) {
  const hash = await bcrypt.hash(req.body.password, 12);
  return prisma.user.create({
    data: { email: req.body.email, password: hash },
  });
}

// SECURE: environment variables for secrets
const jwtSecret = process.env.JWT_SECRET!;

// SECURE: Generic error handling
app.use((err: any, req: any, res: any) => {
  const correlationId = crypto.randomUUID();
  console.error('Error:', { correlationId, message: err.message });
  res.status(500).json({ error: 'Internal server error', correlationId });
});

// SECURE: CORS restricted to allowlist
app.use(cors({ origin: process.env.ALLOWED_ORIGINS?.split(',') ?? [] }));

// SECURE: Security headers
app.use(helmet());

// SECURE: Rate limiting on auth
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });
app.post('/login', authLimiter, (req, res) => {});

// SECURE: JWT with proper expiry and algorithm
function createToken(userId: number) {
  return jwt.sign({ sub: userId }, jwtSecret, {
    algorithm: 'HS256',
    expiresIn: '15m',
  });
}

function verifyToken(token: string) {
  return jwt.verify(token, jwtSecret, { algorithms: ['HS256'] });
}

// SECURE: crypto.randomUUID for tokens
function generateResetToken(): string {
  return crypto.randomUUID();
}

// SECURE: execFile with argument array
import { execFile } from 'child_process';
function safeExec(filename: string) {
  execFile('convert', [filename, 'output.jpg'], () => {});
}

// SECURE: URL validation
function validateUrl(url: string) {
  const parsed = new URL(url);
  const ALLOWED_DOMAINS = ['api.example.com'];
  return ALLOWED_DOMAINS.includes(parsed.hostname);
}
