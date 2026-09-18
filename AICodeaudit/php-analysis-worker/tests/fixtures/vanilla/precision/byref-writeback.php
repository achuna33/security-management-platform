<?php
// Q2 引用捕获回写：闭包 use (&$x) 内写入污点 → 外层 sink 命中
function collect()
{
    $payload = '';
    $fn = function () use (&$payload) {
        $payload = $_GET['p'] ?? '';
    };
    $fn();
    echo $payload; // 经引用回写：XSS 命中
}
