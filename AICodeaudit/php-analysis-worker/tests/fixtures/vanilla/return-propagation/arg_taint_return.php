<?php
// 返回值传播③（回归锁定）：实参污点经被调返回值透传到 SQL Sink
function wrap($t)
{
    return '[' . $t . ']';
}

$v = wrap($_GET['q']);
mysqli_query($link, $v);
