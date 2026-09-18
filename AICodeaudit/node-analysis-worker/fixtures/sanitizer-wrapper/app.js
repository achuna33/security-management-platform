const { exec } = require('child_process');
const validator = require('validator');
const express = require('express');
const app = express();

// 本地 sanitizer 包装：return 即 sanitize 家族表达式（M1-4 过程间清污点）
function cleanCmd(q) {
  return validator.escape(q);
}
function safePath(p) {
  return require('path').basename(p);
}
function runRaw(q) {
  exec(q);
}

app.get('/wrapped', (req, res) => {
  exec(cleanCmd(req.query.q));
});
app.get('/wrapped-path', (req, res) => {
  require('fs').readFileSync(safePath(req.query.p));
});
app.get('/raw', (req, res) => {
  runRaw(req.query.q);
});
app.get('/encoded', (req, res) => {
  res.redirect(encodeURIComponent(req.query.next));
});
module.exports = app;
