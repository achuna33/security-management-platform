<?php
// SSRF 安全对照：严格白名单守卫后的固定 URL 请求，不产生 finding
$allowed = ['https://api.example.com/a', 'https://api.example.com/b'];
$url = $_GET['url'] ?? '';
if (!in_array($url, $allowed, true)) {
    exit('forbidden');
}
$ch = curl_init();
curl_setopt($ch, CURLOPT_URL, $url);
curl_exec($ch);
