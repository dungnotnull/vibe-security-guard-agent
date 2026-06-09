import express from 'express';

const app = express();
app.use(express.json());

// VULNERABILITY 1: SQL Injection via string concatenation
app.post('/api/login', async (req, res) => {
  const { email } = req.body;
  const user = await db.query(
    "SELECT * FROM users WHERE email = '" + email + "'",
  );
  res.json(user);
});

// VULNERABILITY 2: SQL Injection via template literal
app.get('/api/users/:id', async (req, res) => {
  const user = await db.query(
    `SELECT * FROM users WHERE id = ${req.params.id}`,
  );
  res.json(user);
});

// VULNERABILITY 3: SQL Injection via string concat with dynamic table
app.post('/api/search', async (req, res) => {
  const { table, query: search } = req.body;
  const result = await db.query(
    'SELECT * FROM ' + table + " WHERE name LIKE '%" + search + "%'",
  );
  res.json(result);
});

// VULNERABILITY 4: knex.raw with user input
import knex from 'knex';
app.get('/api/products', async (req, res) => {
  const products = await knex.raw(
    `SELECT * FROM products WHERE category = '${req.query.category}'`,
  );
  res.json(products);
});

// VULNERABILITY 5: SQL Injection in DELETE
app.delete('/api/orders/:id', async (req, res) => {
  await db.execute('DELETE FROM orders WHERE id = ' + req.params.id);
  res.json({ success: true });
});
