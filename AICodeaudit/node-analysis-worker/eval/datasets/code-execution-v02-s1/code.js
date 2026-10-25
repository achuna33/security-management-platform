// 生成样本 node-generate-datasets@v1｜code-execution/vuln2/src1｜vulnerable
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.body.id;
  new Function(userInput)();
  res.send('ok');
});
