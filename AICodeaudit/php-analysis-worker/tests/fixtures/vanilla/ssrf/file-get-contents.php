<?php
// P1 SSRF：@file_get_contents 用户可控 URL（@ 抑制 + 中转变量 + scheme 默认值证据）
$url = $_GET['url'] ?? 'http://example.com';
$response = @file_get_contents($url);
