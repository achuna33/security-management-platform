<?php
// T-03 Reflection：字面量目标解析为真实调用（数据实参从 invoke 的 index 1 起）
class R {
    public static function run($x) { mysqli_query($db, 'SELECT ' . $x); }
}
$m = new ReflectionMethod('R', 'run');
$m->invoke(null, $_GET['id']);
