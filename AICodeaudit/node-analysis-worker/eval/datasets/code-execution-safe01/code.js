// 生成样本 node-generate-datasets@v1｜code-execution/safe1｜safe
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  eval("1 + 1");
  res.send('ok');
});
