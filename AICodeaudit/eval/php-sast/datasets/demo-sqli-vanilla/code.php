<?php
// 演示样例（countsTowardMetrics=false）：$_GET 拼接 SQL → mysqli_query，贯通应报
$id = $_GET['id'];
$sql = 'SELECT * FROM users WHERE id = ' . $id;
mysqli_query($link, $sql);
