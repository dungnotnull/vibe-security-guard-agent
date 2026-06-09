import jwt from 'jsonwebtoken';

// VULNERABILITY 1: JWT secret hardcoded
function signToken1(userId: number): string {
  return jwt.sign({ userId }, 'my-super-secret-key-12345');
}

// VULNERABILITY 2: JWT verification with hardcoded secret
function verifyToken1(token: string) {
  return jwt.verify(token, 'my-super-secret-key-12345');
}

// VULNERABILITY 3: API key hardcoded
const OPENAI_API_KEY = 'sk-proj-abc123def456ghi789jkl012mno345pqr678stu';

// VULNERABILITY 4: Database credentials hardcoded
const dbConfig = {
  host: 'localhost',
  user: 'admin',
  password: 'P@ssw0rd123!',
  database: 'production_db',
};

// VULNERABILITY 5: AWS credentials in source
const AWS_ACCESS_KEY = 'AKIAIOSFODNN7EXAMPLE';
const AWS_SECRET_KEY = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';

// VULNERABILITY 6: Generic hardcoded password
const ADMIN_PASSWORD = 'admin123';
const JWT_SECRET = 'dev-secret-do-not-use-in-prod';
