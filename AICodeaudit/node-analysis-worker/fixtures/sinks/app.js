const fs = require('fs');
const http = require('http');
const mongodb = require('mongodb');
const express = require('express');
const app = express();
app.get('/eval', (req, res) => {
  eval(req.query.code);
});
app.get('/path', (req, res) => {
  fs.readFile(req.query.f, () => {});
});
app.get('/ssrf', (req, res) => {
  http.get(req.query.url, () => {});
});
app.get('/sql', (req, res) => {
  db.query('select * from t where id=' + req.query.id);
});
app.get('/nosql', (req, res) => {
  users.find(req.body);
});
app.post('/pp', (req, res) => {
  const o = {};
  o[req.body.k] = req.body.v;
  Object.assign({}, req.body);
});
app.get('/pp-write', (req, res) => {
  obj.__proto__.polluted = req.query.x;
});
module.exports = app;
