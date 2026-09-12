<?php
// 评测集暴露缺口②：ThinkPHP 全局 param() 是 Source
$v = param('id');
system($v);
