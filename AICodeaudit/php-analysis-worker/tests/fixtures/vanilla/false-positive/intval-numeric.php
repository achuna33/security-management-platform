<?php
// 误报对照：intval 整数化后进入数字 SQL 上下文（不报 HIGH，仅证据）
$id = intval($_GET['id']);
$sql = 'SELECT * FROM users WHERE id = ' . $id;
mysqli_query($link, $sql);
