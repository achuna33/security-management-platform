// 生成样本 node-generate-datasets@v1｜cmdi/vuln2/src3｜vulnerable
const express = require('express');
  const { exec, execSync, execFile } = require('child_process');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.headers['x-id'];
  execSync("cat " + userInput);
  res.send('ok');
});
