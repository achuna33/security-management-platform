// 生成样本 node-generate-datasets@v1｜nosql-injection/vuln1/src2｜vulnerable
const express = require('express');
  const mongoColl = require('mongodb').collection('users');
const app = express();

app.get('/t', (req, res) => {
  const userInput = req.params.id;
  mongoColl.find({ name: userInput }).toArray();
  res.send('ok');
});
