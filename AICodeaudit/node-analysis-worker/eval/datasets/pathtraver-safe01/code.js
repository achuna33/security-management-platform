// 生成样本 node-generate-datasets@v1｜pathtraver/safe1｜safe
const express = require('express');
  const fs = require('fs');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  fs.readFile("/data/static/known.txt", () => {});
  res.send('ok');
});
