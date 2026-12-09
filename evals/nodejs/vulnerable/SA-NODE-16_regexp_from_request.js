const express = require('express');
const app = express();

app.get('/search', (req, res) => {
  // The query string becomes the pattern: a crafted value backtracks forever
  const re = new RegExp(req.query.q, 'i');
  res.json(products.filter((p) => re.test(p.name)));
});

app.listen(3000);
