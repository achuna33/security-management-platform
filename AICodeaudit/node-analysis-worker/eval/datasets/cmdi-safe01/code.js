// 生成样本 node-generate-datasets@v1｜cmdi/safe1｜safe
const express = require('express');
  const { exec, execSync, execFile } = require('child_process');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  execFile("ls", [userInput]);
  res.send('ok');
});
