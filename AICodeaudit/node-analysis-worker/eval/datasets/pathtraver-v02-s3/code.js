// 生成样本 node-generate-datasets@v1｜pathtraver/vuln2/src3｜vulnerable
const express = require('express');
  const fs = require('fs');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.headers['x-id'];
  fs.readFileSync("/data/" + userInput);
  res.send('ok');
});
