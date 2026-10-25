// 生成样本 node-generate-datasets@v1｜open-redirect/vuln2/src0｜vulnerable
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  res.location(userInput);
  res.send('ok');
});
