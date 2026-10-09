<?php
// M1.1 mysqli_query 过程式形态：SQL 在 args[1]（args[0] 是链接）。
// - 行 6：文本位拼接带源 → PROVEN
// - 行 7：链接位污点 + 文本位干净 + 绑定数组带源 → SANITIZED（不得因链接位 PROVEN）
$link = $_GET['link'];
$id = $_GET['id'];
mysqli_query($link, 'SELECT * FROM users WHERE id = ' . $id);
mysqli_query($link, 'SELECT * FROM users WHERE id = ?', [$id]);
