'use strict';

// 各语言 Web 输入源判定调研 §10-2 回归：解构赋值形态的 req 源。
// const {cmd} = req.body / const [first] = ... 此前 LHS 只认单标识符，链路全断。
const { exec } = require('child_process');
const app = require('express')();

app.post('/run', (req, res) => {
  const { cmd } = req.body;            // 对象解构
  exec('run ' + cmd);

  const [host] = req.query.hosts ? req.query.hosts.split(',') : [];
  exec('ping -c1 ' + host);            // 数组解构（经由中间变量）
});

app.get('/alias', (req, res) => {
  const { id: userId } = req.query;    // 重命名解构
  exec('lookup ' + userId);
});

module.exports = app;
