const express = require('express');
const db = require('./db');
const app = express();
app.use(express.json());

app.get('/projects', async (req, res) => {
  const tenantId = req.session.tenantId;
  const rows = await db.query('SELECT * FROM projects WHERE tenant_id = $1', [tenantId]);
  res.json(rows);
});

app.post('/invoices', async (req, res) => {
  const { amount } = req.body;
  await db.query('INSERT INTO invoices (tenant_id, amount) VALUES ($1, $2)', [req.session.tenantId, amount]);
  res.sendStatus(201);
});
