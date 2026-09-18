const { exec } = require('child_process');
const path = require('path');
const express = require('express');
const app = express();
app.get('/run', (req, res) => {
  exec(path.basename(req.query.q));
});
module.exports = app;
