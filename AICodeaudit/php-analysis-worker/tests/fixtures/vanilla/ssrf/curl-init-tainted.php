<?php
// P1 SSRF：curl_init 直接接收用户可控 URL，句柄污点经返回值透传到 curl_exec
$ch = curl_init($_GET['url']);
curl_exec($ch);
