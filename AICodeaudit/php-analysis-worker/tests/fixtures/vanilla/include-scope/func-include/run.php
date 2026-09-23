<?php

/**
 * TODO-066 S2 主用例（攻击者视角）：函数内 include 模板读包含者局部变量——
 * PHP 将被包含文件顶层并入包含点作用域；修复前 tpl.php 独立 file-scope
 * 分析看不到 $cmd 污点，命令注入 0 finding 漏报。
 */
function render()
{
    $cmd = $_GET['c'];
    include __DIR__ . '/tpl.php';
}
render();
