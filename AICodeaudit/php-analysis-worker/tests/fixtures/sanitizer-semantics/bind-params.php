<?php
// M1.1 参数绑定语义对照：
// - 行 6：SQL 文本位干净 + 绑定数组带源 → SANITIZED 证据行（bind-param-position），不得 PROVEN
// - 行 7：SQL 文本位拼接带源 → 保持 PROVEN（真实注入）
$id = $_GET['id'];
$sql = 'SELECT * FROM users WHERE id = ?';
$db->query($sql, [$id]);
$db->query('SELECT * FROM users WHERE id = ' . $id);
