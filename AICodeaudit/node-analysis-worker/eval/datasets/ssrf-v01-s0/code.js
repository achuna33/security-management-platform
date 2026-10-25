// 生成样本 node-generate-datasets@v1｜ssrf/vuln1/src0｜vulnerable
const express = require('express');
  const axios = require('axios');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  axios.get(userInput);
  res.send('ok');
});
