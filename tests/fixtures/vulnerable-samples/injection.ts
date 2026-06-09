import { exec, execSync, spawn } from 'child_process';
import express from 'express';

const app = express();

// VULNERABILITY 1: Command injection via exec with template literal
app.post('/api/convert', (req, res) => {
  exec(`convert ${req.body.filename} output.jpg`, (err, stdout) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ output: stdout });
  });
});

// VULNERABILITY 2: Command injection via execSync
app.get('/api/git-clone', (req, res) => {
  const output = execSync(
    `git clone ${req.query.repoUrl} /tmp/repo`,
  );
  res.json({ output: output.toString() });
});

// VULNERABILITY 3: eval with user input
app.post('/api/calculate', (req, res) => {
  const result = eval(req.body.expression);
  res.json({ result });
});

// VULNERABILITY 4: new Function with user input
app.post('/api/dynamic', (req, res) => {
  const fn = new Function('data', req.body.code);
  const result = fn(req.body.data);
  res.json({ result });
});

// VULNERABILITY 5: SSRF via user-controlled URL
app.post('/api/fetch-url', async (req, res) => {
  const response = await fetch(req.body.url);
  const body = await response.text();
  res.json({ body });
});

// VULNERABILITY 6: SSRF via axios
import axios from 'axios';
app.get('/api/preview', async (req, res) => {
  const response = await axios.get(req.query.url);
  res.json(response.data);
});
