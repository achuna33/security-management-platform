<?php
// P1 路径穿越：两跳中转（$file → 常量前缀拼接）后 file_get_contents
$file = $_GET['file'] ?? 'hello.txt';
$base = '/var/www/files/';
$full = $base . $file;
$content = file_get_contents($full);
