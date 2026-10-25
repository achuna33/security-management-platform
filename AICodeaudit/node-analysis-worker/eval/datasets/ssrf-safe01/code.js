// 生成样本 node-generate-datasets@v1｜ssrf/safe1｜safe
const express = require('express');
  const axios = require('axios');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.query.id;
  axios.get("https://api.internal.example.com/v1");
  res.send('ok');
});
