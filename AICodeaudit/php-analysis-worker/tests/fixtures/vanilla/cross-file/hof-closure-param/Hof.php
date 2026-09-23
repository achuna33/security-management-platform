<?php

/**
 * TODO-065 批次 B fixture：HOF 闭包接收者调用链（方法名避开 sink 名单——
 * 曾用 `query` 名撞 sink 规则产生伪 PROVEN 掩盖断链，勿改回）。
 */
class SvcA
{
    public function runQueryA($q)
    {
        system('ls ' . $q);
    }
}

class SvcB
{
    public function runQueryB($q)
    {
        system('grep ' . $q . ' /var/log/app.log');
    }
}

// 形态 1（批次 B 目标）：闭包【形参】作接收者——修复前双侧断链（命令注入漏检 0 finding）
array_map(function (SvcA $svcA) {
    return $svcA->runQueryA($_GET['q']);
}, [new SvcA()]);

// 形态 2（守卫用例，防修 A 断 B）：use 捕获接收者——修复前后都必须保持 PROVEN
$captured = new SvcB();
array_map(function ($item) use ($captured) {
    return $captured->runQueryB($_GET['q']);
}, ['x']);
