const express = require('express');
const fs = require('fs');
const app = express();

app.get('/files', (req, res) => {
  const path = req.query.path;
  fs.readFile('/data/share/' + path, (err, data) => {
    res.send(data);
  });
});

app.listen(3000);
