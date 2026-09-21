const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const express = require('express');
const app = express();

function attachCmd(req, res, next) {
  req.cmd = req.query.q;
  next();
}

function cleanFile(req, res, next) {
  req.file = path.basename(req.query.p);
  next();
}

function handleRaw(req, res) {
  exec(req.cmd);
}

function handleClean(req, res) {
  fs.readFileSync(req.file);
}

app.use(attachCmd);
app.use(cleanFile);
app.get('/raw', handleRaw);
app.get('/clean', handleClean);
module.exports = app;
