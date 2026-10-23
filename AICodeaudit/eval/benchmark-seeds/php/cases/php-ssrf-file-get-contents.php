<?php
// 漏洞：SSRF——用户可控 URL 服务端抓取（规则内 taint）
function preview() {
    $url = $_GET['url'];
    echo file_get_contents($url);
}
