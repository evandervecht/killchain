const express = require('express');
const app = express();

app.use(express.json({ limit: '100kb' }));

// Only the import route accepts a larger body
app.post('/api/import', express.json({ limit: '5mb' }), (req, res) => {
  res.json({ received: Object.keys(req.body).length });
});

app.listen(3000);
