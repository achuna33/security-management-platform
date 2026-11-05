'use strict';

// 对照组：真实路由挂载调用在文件内存在——handler 首参播种照常工作，保持 PROVEN。
const { exec } = require('child_process');
const app = require('express')();

app.get('/task', (req, res) => {
  exec('ping -c1 ' + req.ip);
});

module.exports = app;
