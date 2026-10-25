// 生成样本 node-generate-datasets@v1｜ssrf/vuln1/src1｜vulnerable
const express = require('express');
  const axios = require('axios');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.body.id;
  axios.get(userInput);
  res.send('ok');
});
