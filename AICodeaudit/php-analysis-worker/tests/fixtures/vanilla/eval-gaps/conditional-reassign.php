<?php
// 评测集暴露缺口①：条件分支内重赋值不得清污（may-合并）
$x = $_GET['q'];
if ($x === '') { $x = 'default'; }
mysqli_query($link, 'SELECT * FROM t WHERE c = ' . $x);
