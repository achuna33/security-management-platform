<?php
// TODO-138：Header 是一等 Web 输入源——$_SERVER['HTTP_*'] / getallheaders() / Symfony ->headers bag
// 修复前 taxonomyFromOrigin 不命中任何 WEB_REQUEST 关键词，落 UNKNOWN（base 20）；
// 修复后 kind=WEB_REQUEST（base 50）+ sourceCategory=HTTP_HEADER

// ① $_SERVER 的 HTTP_* 项
$token = $_SERVER['HTTP_X_TOKEN'];
mysqli_query($link, 'SELECT * FROM sessions WHERE token = ' . $token);

// ② getallheaders() 全量头（TODO-138 新增 Source 函数）
$headers = getallheaders();
$trace = $headers['X-Trace-Id'];
system('logger ' . $trace);

// ③ Symfony headers bag
$lang = $request->headers->get('accept-language');
echo "Lang: " . $lang;
