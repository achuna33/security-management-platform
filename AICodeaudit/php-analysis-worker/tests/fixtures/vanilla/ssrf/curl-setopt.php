<?php
// P1 SSRF：curl_setopt($ch, CURLOPT_URL, 用户可控 URL)——选项在 args[1]、URL 在 args[2]
$url = $_GET['url'] ?? 'https://example.com';
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $url);
curl_exec($ch);
