<?php
// T-02 高阶函数：array_map 闭包字面量回调——数据实参污点内联绑定到回调首形参
$cmds = [$_GET['cmd']];
array_map(function ($v) { system($v); }, $cmds);
