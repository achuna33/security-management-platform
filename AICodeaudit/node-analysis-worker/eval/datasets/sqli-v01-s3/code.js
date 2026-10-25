// 生成样本 node-generate-datasets@v1｜sqli/vuln1/src3｜vulnerable
const express = require('express');
  const sqlDb = require('mysql2');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.headers['x-id'];
  sqlDb.query("SELECT * FROM users WHERE id='" + userInput + "'");
  res.send('ok');
});
