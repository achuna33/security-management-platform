<?php
// 增量等价：污点源在未变更 caller，sink 在变更 changed.php（验证调用方闭包）
function entry()
{
    $x = $_GET['x'] ?? '';
    helper($x);
}
