<?php
// M-defect8 嵌套命名函数：方法体/函数体内的 function f(){} 条件声明（may 语义），
// 修复前不入 callables 导致调用链断（漏检）。
function runner()
{
    function sinkHelper($x)
    {
        mysqli_query($db, 'SELECT ' . $x);
    }

    function cleanHelper($y)
    {
        mysqli_query($db, 'SELECT ' . $cleanConst);
    }

    sinkHelper($_GET['id']);
    cleanHelper($_GET['other']);
}

runner();
