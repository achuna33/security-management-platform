<?php
// 返回值传播②：return 链（outer→inner）fixpoint，调用方变量继承后进命令执行 Sink
function inner()
{
    return $_POST['cmd'];
}

function outer()
{
    return inner();
}

$cmd = outer();
system('sh -c ' . $cmd);
