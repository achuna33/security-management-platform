<?php
// P0 SQL 注入：$_GET 拼接进入 mysqli_query
$id = $_GET['id'];
$sql = 'SELECT * FROM users WHERE id = ' . $id;
mysqli_query($link, $sql);
