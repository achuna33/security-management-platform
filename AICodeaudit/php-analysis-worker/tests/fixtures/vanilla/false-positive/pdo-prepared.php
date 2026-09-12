<?php
// 误报对照：PDO 参数绑定（prepare + execute 数组传参）
$id = $_GET['id'];
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?');
$stmt->execute([$id]);
