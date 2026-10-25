// 生成样本 node-generate-datasets@v1｜code-execution/vuln2/src2｜vulnerable
const express = require('express');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.params.id;
  new Function(userInput)();
  res.send('ok');
});
