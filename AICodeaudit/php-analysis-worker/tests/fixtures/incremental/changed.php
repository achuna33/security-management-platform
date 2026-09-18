<?php
// 增量等价：变更目标文件（sink 在此，污点经 caller 流入）
function helper($v)
{
    mysqli_query($link, 'SELECT * FROM t WHERE a = ' . $v);
}
