'use strict';

const express = require('express');
const { runCmd } = require('./lib/runCmd');

const app = express();
app.get('/run', (req, res) => {
  runCmd(req.query.q);
  res.send('ok');
});
module.exports = app;
