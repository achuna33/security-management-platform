<?php
// 漏洞：弱随机——会话令牌用 mt_rand 生成（规则外 semantic-crypto）
function createSession() {
    $_SESSION['token'] = bin2hex(strval(mt_rand())); // 可预测，应使用 random_bytes(32)
}
