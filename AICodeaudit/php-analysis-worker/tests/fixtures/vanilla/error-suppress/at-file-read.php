<?php
// @ 抑制符不应使 Sink 逃逸：@file_get_contents 用户可控路径（无 URL scheme 证据，判路径读取）
$file = $_GET['file'] ?? 'hello.txt';
$content = @file_get_contents(__DIR__ . '/files/' . $file);
