const { exec } = require('child_process');
const express = require('express');
const app = express();
function s0(q) { exec(q); }
function s1(q) { s0(q); }
function s2(q) { s1(q); }
function s3(q) { s2(q); }
function s4(q) { s3(q); }
function s5(q) { s4(q); }
function s6(q) { s5(q); }
function s7(q) { s6(q); }
function s8(q) { s7(q); }
function s9(q) { s8(q); }
app.get('/run', (req, res) => {
  s9(req.query.q);
});
module.exports = app;
