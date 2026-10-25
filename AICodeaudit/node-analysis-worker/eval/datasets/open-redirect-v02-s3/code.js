// 生成样本 node-generate-datasets@v1｜open-redirect/vuln2/src3｜vulnerable
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.headers['x-id'];
  res.location(userInput);
  res.send('ok');
});
