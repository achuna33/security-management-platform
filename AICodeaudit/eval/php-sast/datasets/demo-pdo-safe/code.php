<?php
// 演示样例（countsTowardMetrics=false）：PDO 参数绑定安全对照，不应报 PROVEN
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$stmt->execute([$_GET['id']]);
