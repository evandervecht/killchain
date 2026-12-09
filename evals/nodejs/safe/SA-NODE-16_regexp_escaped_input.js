const express = require('express');
const app = express();

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

app.get('/search', (req, res) => {
  const q = String(req.query.q || '').slice(0, 100);
  const re = new RegExp(escapeRegExp(q), 'i');
  res.json(products.filter((p) => re.test(p.name)));
});

app.listen(3000);
