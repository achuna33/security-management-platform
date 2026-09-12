<?php
// 误报对照：in_array 严格白名单守卫（§6.5.2 第 3 类强约束），守卫后进入命令执行
$cmd = $_GET['cmd'];
if (!in_array($cmd, ['start', 'stop'], true)) {
    exit('invalid cmd');
}
system('svc ' . $cmd);
