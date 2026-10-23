<?php
// 安全对照：PDO 预处理参数绑定（safe——不应报 PROVEN）
function findUserSafe(PDO $pdo) {
    $stmt = $pdo->prepare("SELECT id, name FROM users WHERE name = ?");
    $stmt->execute([$_GET['name']]);
    return $stmt->fetchAll();
}
