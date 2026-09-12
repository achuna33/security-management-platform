<?php
// 下标敏感③（正控）：整组拷贝自超全局 → 任意下标读均污染（保守正确）
$all = $_GET;
mysqli_query($link, 'SELECT * FROM t WHERE k=' . $all['k']);
