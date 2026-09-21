<?php
// T-05 参数档位返回摘要：净化包装判净、透传函数保真
// - cleanId：return intval($x) —— 幸存档 = 全档−sql → 调用点 sql 档被清（不误报）
// - passThrough：return $x —— 幸存档 = 全档 → 调用点保真（不漏报）
function cleanId($x) { return intval($x); }
$a = cleanId($_GET['id']);
mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $a);

function passThrough($x) { return $x; }
$b = passThrough($_GET['q']);
mysqli_query($db2, 'SELECT * FROM t WHERE q = ' . $b);
