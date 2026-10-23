'use strict';

const express = require('express');
const { exec } = require('child_process');

const app = express();

app.get('/run', (req, res) => {
  exec('ls ' + req.query.q);
  res.send('ok');
});
module.exports = app;
