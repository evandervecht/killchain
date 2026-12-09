const express = require('express');
const multer = require('multer');

const app = express();
const upload = multer({
  dest: '/tmp/uploads',
  limits: { fileSize: 5 * 1024 * 1024, files: 1 },
});

app.post('/avatar', upload.single('file'), (req, res) => {
  res.json({ path: req.file.path });
});

app.listen(3000);
