<?php
// P2 安全对照：password_hash 正确用法 / env 动态取值 / 占位与低熵值 / 非口令 md5 / GCM 模式——均不报
$hash = password_hash($password, PASSWORD_DEFAULT);
$key = getenv('API_KEY');
$apiKey = 'changeme';
$secret = 'short';
$data = 'x';
$cipher = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv);
$checksum = md5($contents);
