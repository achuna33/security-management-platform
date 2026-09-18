const { exec } = require('child_process');
const express = require('express');
const app = express();
app.get('/run', (req, res) => {
  const cmd = 'ls ' + req.query.q;
  exec(cmd, (err, stdout) => {
    res.send(stdout);
  });
});
module.exports = app;
