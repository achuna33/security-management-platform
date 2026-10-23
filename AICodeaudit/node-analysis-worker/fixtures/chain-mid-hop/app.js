'use strict';

const { exec } = require('child_process');
const express = require('express');

const app = express();

function sink(q) {
  exec('echo ' + q);
}

function mid(q) {
  sink(q);
}

app.get('/run', (req, res) => {
  mid(req.query.q);
  res.send('ok');
});
module.exports = app;
