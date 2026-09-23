<?php

/**
 * TODO-066 S2：被包含文件顶层 return 值成为 include 表达式值——
 * config 注入形态（含声明语句跳过：config.php 内函数声明不得触发内联副作用）。
 */
function loadConfig()
{
    return include __DIR__ . '/config.php';
}

$dsn = loadConfig();
system('ping -c 1 ' . $dsn);
