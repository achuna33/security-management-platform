<?php

namespace app\controller;

class Index
{
    public function callTerminal(): void
    {
        $x = $_GET['c'];
        (new \app\service\Terminal())->runDanger($x);
    }
}
