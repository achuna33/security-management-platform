<?php
// §6.5.1 闭包 use 捕获：捕获即传播——Laravel 闭包路由/中间件常见形态
$id = $_GET['id'] ?? '1';
$handler = function () use ($id) {
    $sql = 'SELECT * FROM users WHERE id = ' . $id;
    mysqli_query($link, $sql);
};
