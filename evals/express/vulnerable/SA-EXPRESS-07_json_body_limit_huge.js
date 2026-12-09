const express = require('express');
const app = express();

// 1 GB of JSON is buffered and parsed in memory per request
app.use(express.json({ limit: '1gb' }));

app.post('/api/import', (req, res) => {
  res.json({ received: Object.keys(req.body).length });
});

app.listen(3000);
