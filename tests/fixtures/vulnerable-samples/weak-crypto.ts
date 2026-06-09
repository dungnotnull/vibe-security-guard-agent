import crypto from 'crypto';
import bcrypt from 'bcrypt';

// VULNERABILITY 1: MD5 password hashing
function hashPassword1(password: string): string {
  return crypto.createHash('md5').update(password).digest('hex');
}

// VULNERABILITY 2: SHA1 password hashing
function hashPassword2(password: string): string {
  return crypto.createHash('sha1').update(password).digest('hex');
}

// VULNERABILITY 3: Math.random() for token generation
function generateResetToken(): string {
  return Math.random().toString(36).substring(2);
}

function generateOTP(): number {
  return Math.floor(Math.random() * 1000000);
}

// VULNERABILITY 4: AES-ECB mode
function encryptSensitive(data: string, key: Buffer): string {
  const cipher = crypto.createCipheriv('aes-256-ecb', key, Buffer.alloc(0));
  return cipher.update(data, 'utf8', 'hex') + cipher.final('hex');
}

// VULNERABILITY 5: Plaintext password stored
import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

async function createUser(req: any) {
  const user = await prisma.user.create({
    data: {
      email: req.body.email,
      password: req.body.password, // Not hashed!
    },
  });
  return user;
}

// VULNERABILITY 6: Password directly compared with ===
async function loginUser(email: string, password: string) {
  const user = await prisma.user.findUnique({ where: { email } });
  if (user!.password === password) {
    return { token: 'jwt-token' };
  }
  throw new Error('Invalid credentials');
}
