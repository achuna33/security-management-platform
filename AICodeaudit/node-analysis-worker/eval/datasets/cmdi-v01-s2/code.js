// 生成样本 node-generate-datasets@v1｜cmdi/vuln1/src2｜vulnerable
const express = require('express');
  const { exec, execSync, execFile } = require('child_process');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.params.id;
  exec("ls " + userInput);
  res.send('ok');
});
