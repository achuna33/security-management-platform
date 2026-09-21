<?php
// T-03 call_user_func_array：数组对存入变量后作为目标 spec —— ['Q','run'] 合成静态目标
class Q {
    public static function run($x) { mysqli_query($db, 'SELECT ' . $x); }
}
$pair = ['Q', 'run'];
call_user_func_array($pair, [$_GET['id']]);
