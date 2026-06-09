import express from 'express';
import jwt from 'jsonwebtoken';

const app = express();

// VULNERABILITY 1: Missing auth on sensitive endpoint
app.get('/api/admin/users', async (req, res) => {
  const users = await db.query('SELECT * FROM users');
  res.json(users);
});

// VULNERABILITY 2: JWT without expiry
app.post('/api/login', (req, res) => {
  const token = jwt.sign({ userId: 1, role: 'admin' }, process.env.JWT_SECRET!);
  res.json({ token });
});

// VULNERABILITY 3: JWT with 'none' algorithm allowed
app.post('/api/verify', (req, res) => {
  try {
    const decoded = jwt.verify(req.body.token, process.env.JWT_SECRET!, {
      algorithms: ['HS256', 'none'],
    });
    res.json({ valid: true, user: decoded });
  } catch {
    res.status(401).json({ valid: false });
  }
});

// VULNERABILITY 4: Password compared with === (timing attack)
app.post('/api/auth', async (req, res) => {
  const user = await db.query('SELECT * FROM users WHERE email = ?', [
    req.body.email,
  ]);
  if (user.password === req.body.password) {
    const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET!);
    res.json({ token });
  } else {
    res.status(401).json({ error: 'Invalid credentials' });
  }
});

// VULNERABILITY 5: Delete without auth check
app.delete('/api/users/:id', async (req, res) => {
  await db.query('DELETE FROM users WHERE id = ?', [req.params.id]);
  res.json({ success: true });
});

// VULNERABILITY 6: RS256+HS256 confusion possible
app.get('/api/verify-token', (req, res) => {
  const decoded = jwt.verify(req.query.token!, process.env.JWT_PUBLIC_KEY!, {
    algorithms: ['RS256', 'HS256'],
  });
  res.json(decoded);
});
