<?php
// P0 命令执行：$_POST 拼接进入 system
$cmd = $_POST['cmd'];
system('ls ' . $cmd);
