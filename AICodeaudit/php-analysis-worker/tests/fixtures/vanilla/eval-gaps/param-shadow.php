<?php
// 缺口②守卫：用户自定义同名函数遮蔽框架 Source——不产生污点
// （遮蔽按项目级生效：本文件定义的 input() 让全项目的 input() 调用都不再视为 Source）
function input(string $k): string { return 'const-' . $k; }
$v = input('id');
system($v);
