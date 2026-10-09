<?php

namespace app\service;

class Terminal
{
    // 非 *Controller 类、非 controller 目录：仅能经调用边到达（M2.1 内联 new 解析）
    public function runDanger($x): void
    {
        system('echo ' . $x);
    }
}
