<?php
// M-defect1 命名/展开实参：按名绑定与字面量展开（修复前全部按源码下标错绑）。
// 正例 1：污点在命名实参 second（形参槽 1）——修复前按位置绑到 $first，sink 不命中（漏检）。
// 正例 2：污点在命名实参 first（形参槽 0）——按名与按位一致，回归锚点。
// 负例：污点在命名实参 extra（形参槽 1），sink 用 $cmd（槽 0）——修复前位置错绑误报。
function querySecond($first, $second) { mysqli_query($db, 'SELECT ' . $second); }
function queryFirst($first, $second) { mysqli_query($db, 'SELECT ' . $first); }
function execExtra($cmd, $extra) { system($cmd); }
function spreadBind($a, $b) { mysqli_query($db, 'SELECT ' . $b); }
function spreadUnknown($a, $b) {
    mysqli_query($db, 'SELECT ' . $a);
    mysqli_query($db, 'SELECT ' . $b);
}

querySecond(first: 'safe', second: $_GET['id']);
queryFirst(first: $_GET['name'], second: 'safe');
execExtra(extra: $_GET['opt']);
spreadBind(...['safe-literal', $_GET['bid']]);
spreadUnknown(...$_GET['parts']);
