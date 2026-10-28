const express = require('express');
const { exec } = require('child_process');
const app = express();

app.get('/tools/ping', (req, res) => {
  const host = req.query.host;
  exec('ping -c 1 ' + host, (err, out) => res.send(out));
});

app.listen(3000);
