// 生成样本 node-generate-datasets@v1｜cmdi/vuln1/src1｜vulnerable
const express = require('express');
  const { exec, execSync, execFile } = require('child_process');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.body.id;
  exec("ls " + userInput);
  res.send('ok');
});
