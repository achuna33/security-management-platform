// 生成样本 node-generate-datasets@v1｜open-redirect/vuln2/src1｜vulnerable
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.body.id;
  res.location(userInput);
  res.send('ok');
});
