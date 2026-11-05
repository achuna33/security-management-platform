'use strict';

// 各语言 Web 输入源判定调研 §10-1：本文件出现框架字样（require('express')）但
// 没有任何路由挂载调用——参数名撞 req 的内部工具函数不得被标 handler 播种 HTTP 污点。
// req.ip 不在正则兜底成员表（query/body/params/headers/cookie）内：只有 handler
// 首参播种能污到这里，是本回归的观测点。
const express = require('express');
const { exec } = require('child_process');

function runTask(req) {
  exec('ping -c1 ' + req.ip);
}

module.exports = { runTask, express };
