// 生成样本 node-generate-datasets@v1｜code-execution/vuln2/src3｜vulnerable
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.headers['x-id'];
  new Function(userInput)();
  res.send('ok');
});
