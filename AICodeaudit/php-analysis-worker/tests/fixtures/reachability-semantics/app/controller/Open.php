<?php

namespace app\controller;

class Open
{
    protected array $noNeedLogin = ['ping'];
    protected array $noNeedPermission = ['area'];

    public function ping(): void
    {
        $x = $_GET['c'];
        system('echo ' . $x);
    }

    public function area(): void
    {
        $x = $_GET['a'];
        file_put_contents('/tmp/area.txt', $x);
    }

    public function adminOnly(): void
    {
        if (!$this->auth->isSuperAdmin()) {
            return;
        }
        $x = $_GET['p'];
        file_put_contents('/tmp/priv.txt', $x);
    }
}
