<?php
// 返回值传播①：被调函数 return 内部 Source（$_GET），调用方变量继承污点后进 XSS Sink
function get_user_template($name)
{
    return '<p>' . $_GET['name'] . '</p>';
}

$page = get_user_template($name);
echo $page;
