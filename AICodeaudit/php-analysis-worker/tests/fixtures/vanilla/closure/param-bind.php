<?php
// T-02 闭包形参绑定：$f = function...{}; $f($tainted) —— 调用点实参流入闭包形参
//（此前闭包形参恒判干净，整类漏报；registry-miss 守卫见 param-clean.php）
$id = $_GET['id'];
$f = function ($x) { mysqli_query($db, 'SELECT ' . $x); };
$f($id);
