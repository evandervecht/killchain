const crypto = require('crypto');
const express = require('express');
const app = express();

app.post('/webhooks/github', express.raw({ type: '*/*' }), (req, res) => {
  const sig = req.get('X-Hub-Signature-256') || '';
  const ok = 'sha256=' + crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(req.body).digest('hex') === sig;
  if (!ok) return res.sendStatus(401);
  res.sendStatus(204);
});
