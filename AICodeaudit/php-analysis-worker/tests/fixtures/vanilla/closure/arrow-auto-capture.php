<?php
// ArrowFunction 按值自动捕获：外层污点直接进入 fn 表达式
$cmd = $_POST['cmd'] ?? '';
$run = fn () => system('echo ' . $cmd);
