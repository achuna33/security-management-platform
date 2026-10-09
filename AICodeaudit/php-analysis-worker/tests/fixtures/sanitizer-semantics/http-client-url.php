<?php
// M1.2e HTTP 客户端 request($method, $uri, $options) 语义（15372 logStart 形态）：
// - 行 7：固定方法 + 字面路径 + 污点只在 options.query —— 不是 SSRF，不得 PROVEN
// - 行 11：$uri 本身带源 —— 真实 URL 控制面，保持 PROVEN
require 'vendor/guzzle/guzzle/src/Client.php';

$id = $_GET['id'];
$client = get_ba_client();
$client->request('GET', '/api/v6.Crud/info', [
    'query' => ['id' => $id, 'server' => 1, 'ba-user-token' => $_GET['token']],
]);

$taintedUrl = $_GET['url'];
$client->request('GET', $taintedUrl, ['query' => ['x' => 1]]);
