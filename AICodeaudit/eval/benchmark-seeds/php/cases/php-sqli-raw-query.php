<?php
// 漏洞：SQL 注入——$_GET 直接拼接（规则内 taint）
function findUser(PDO $pdo) {
    $name = $_GET['name'];
    $sql = "SELECT * FROM users WHERE name = '" . $name . "'";
    return $pdo->query($sql)->fetchAll();
}
