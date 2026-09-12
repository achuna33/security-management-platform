<?php
// 下标敏感④（保守性）：动态下标写入视为可能落入任意槽 → 字面槽读取命中（[*] 标记）
$map = [];
$map[$_GET['slot']] = $_GET['value'];
mysqli_query($link, 'SELECT * FROM t WHERE v=' . $map['other']);
