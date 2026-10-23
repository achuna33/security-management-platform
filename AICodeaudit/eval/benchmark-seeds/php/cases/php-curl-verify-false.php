<?php
// 漏洞：TLS 校验关闭（规则外 semantic-crypto）
function callUpstream(string $url): string {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_SSL_VERIFYPEER => false, // 缺陷：应保持 true
        CURLOPT_SSL_VERIFYHOST => 0,
    ]);
    return curl_exec($ch);
}
