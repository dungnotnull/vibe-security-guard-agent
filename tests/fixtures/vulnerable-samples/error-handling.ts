import express from 'express';

const app = express();

// VULNERABILITY 1: Stack trace exposed via err.stack
app.get('/api/data', async (req, res) => {
  try {
    const data = await fetchData();
    res.json(data);
  } catch (err: any) {
    res.status(500).json({ error: err.stack });
  }
});

// VULNERABILITY 2: Raw Error object returned
app.post('/api/submit', async (req, res) => {
  try {
    await processSubmission(req.body);
    res.json({ success: true });
  } catch (err: any) {
    res.status(500).json({ error: err });
  }
});

// VULNERABILITY 3: Password logged in console
app.post('/api/login', (req, res) => {
  console.log('Login attempt:', { email: req.body.email, password: req.body.password });
  res.json({ success: true });
});

// VULNERABILITY 4: Token logged
app.post('/api/auth', (req, res) => {
  const token = generateToken(req.body);
  console.log('Generated token:', token);
  res.json({ token });
});

// VULNERABILITY 5: Error with internal message
app.use((err: any, req: any, res: any) => {
  res.status(500).json({
    error: err.message,
    file: err.fileName,
    line: err.lineNumber,
  });
});

// VULNERABILITY 6: CORS wildcard
import cors from 'cors';
app.use(cors({ origin: '*' }));
