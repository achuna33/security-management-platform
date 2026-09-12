<?php
// 误报对照：先赋值再输出的 XSS 转义（SANITIZED 证据行 + Sanitizer 生效名单）
$name = htmlspecialchars($_GET['name']);
echo $name;
