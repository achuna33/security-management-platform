<?php
// 下标敏感①：数组字面量按键分槽——id 槽污点、mode 槽干净，两个 Sink 各自命中/不命中
$params = ['id' => $_GET['id'], 'mode' => 'list'];
mysqli_query($link, 'SELECT * FROM t WHERE id=' . $params['id']);   // 期望 PROVEN
mysqli_query($link, 'SELECT * FROM t LIMIT ' . $params['mode']);    // 对照：不报（mode 槽未污染）
