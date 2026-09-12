<?php
// 误报对照：htmlspecialchars 对 SQL 场景无效（仍应报 SQL 注入）
$q = htmlspecialchars($_GET['q']);
$sql = 'SELECT * FROM users WHERE name = ' . $q;
mysqli_query($link, $sql);
