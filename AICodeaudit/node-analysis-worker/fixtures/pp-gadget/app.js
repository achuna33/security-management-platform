const express = require('express');
const { spawn } = require('child_process');
const app = express();
app.post('/merge', (req, res) => {
  const opts = {};
  Object.assign(opts, req.body);
  spawn('ls', { shell: opts.shell });
});
module.exports = app;
