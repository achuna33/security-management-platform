// 生成样本 node-generate-datasets@v1｜open-redirect/safe1｜safe
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  res.redirect("/home");
  res.send('ok');
});
