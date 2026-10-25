// 生成样本 node-generate-datasets@v1｜pathtraver/vuln1/src2｜vulnerable
const express = require('express');
  const fs = require('fs');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.params.id;
  fs.readFile("/data/" + userInput, () => {});
  res.send('ok');
});
