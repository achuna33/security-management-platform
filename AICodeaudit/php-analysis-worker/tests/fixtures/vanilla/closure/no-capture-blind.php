<?php
// 未 use 捕获的外层污点变量在闭包内按 PHP 作用域语义不可见：不应命中
$name = $_GET['name'] ?? '';
$fn = function () {
    echo $name;
};
