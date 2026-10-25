// 生成样本 node-generate-datasets@v1｜sqli/vuln2/src0｜vulnerable
const express = require('express');
  const { exec, execSync, execFile } = require('child_process');
  const sqlDb = require('mysql2');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  sqlDb.execute("UPDATE t SET v='" + userInput + "'");
  res.send('ok');
});
