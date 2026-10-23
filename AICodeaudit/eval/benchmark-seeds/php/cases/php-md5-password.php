<?php
// 漏洞：弱哈希口令存储——MD5 无盐（规则外 semantic-crypto）
function register(PDO $pdo) {
    $hash = md5($_POST['password']); // 应使用 password_hash()
    $pdo->prepare("INSERT INTO users (email, pwd_hash) VALUES (?, ?)")
        ->execute([$_POST['email'], $hash]);
}
