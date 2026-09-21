<?php
// T-04 跨命名空间不遮蔽：App\input 对 Web 命名空间不可见（PHP 解析序无向上回退）、
// 全局 input() 未定义 → 框架 Source 生效（此前项目级遮蔽把全项目 input() 误杀）
namespace Web;

$v = input('id');
system($v);
