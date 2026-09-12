<?php
// 评测集暴露缺口④：strlen 等标量变换截断污点（返回值非攻击者可控载荷）
echo strlen($_GET['x']);
$n = count($_GET['list']);
echo $n;
