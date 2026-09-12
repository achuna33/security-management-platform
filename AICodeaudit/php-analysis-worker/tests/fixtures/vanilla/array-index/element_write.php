<?php
// 下标敏感②：元素写入只污染目标槽——name 槽污点、limit 槽干净
$row = [];
$row['name'] = $_POST['name'];
$row['limit'] = 10;
mysqli_query($link, 'SELECT * FROM t WHERE name=' . $row['name']);  // 期望 PROVEN
system('head -c ' . $row['limit']);                                  // 对照：不报（limit 槽未污染）
