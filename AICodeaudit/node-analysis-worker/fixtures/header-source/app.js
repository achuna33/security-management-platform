'use strict';

// TODO-138：Header/Cookie/上传与参数、请求体同为攻击者可控 Web 输入面。
// Express 形态：req.headers / req.cookies / multer req.file 拼接进入危险 Sink。
const { exec } = require('child_process');
const express = require('express');
const app = express();

app.get('/header', (req, res) => {
  exec('logger ' + req.headers['x-trace-id']);
});

app.get('/cookie', (req, res) => {
  exec('logger ' + req.cookie.session);
});

app.post('/upload', (req, res) => {
  exec('logger ' + req.file.originalname);
});
