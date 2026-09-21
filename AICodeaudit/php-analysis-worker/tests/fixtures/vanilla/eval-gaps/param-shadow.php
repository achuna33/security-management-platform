<?php
// 缺口②守卫：用户自定义同名函数遮蔽框架 Source——不产生污点
// （T-04 起遮蔽按调用文件命名空间判定：本文件 App\input() 遮蔽本命名空间调用，
// PHP 解析序「同命名空间 → 全局」；跨命名空间不遮蔽见 param-shadow-cross.php）
namespace App;

function input(string $k): string { return 'const-' . $k; }
$v = input('id');
system($v);
