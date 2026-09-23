'use strict';

const express = require('express');
import { runCmd } from './lib/runCmd.js';

const app = express();
app.get('/run', (req, res) => {
  runCmd(req.query.q);
  res.send('ok');
});
module.exports = app;
