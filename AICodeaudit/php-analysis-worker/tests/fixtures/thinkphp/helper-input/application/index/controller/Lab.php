<?php
namespace app\index\controller;

use think\Db;

class Lab
{
    public function sql()
    {
        $id = input('get.id', '1');
        return Db::query('SELECT * FROM users WHERE id = ' . $id);
    }

    public function cmd()
    {
        $host = input('get.host', '127.0.0.1');
        exec('ping -c 1 ' . $host);
    }

    public function inc()
    {
        $file = input('get.file', 'home');
        include $file . '.php';
    }

    public function ev()
    {
        $code = input('get.code', 'echo 1;');
        eval($code);
    }

    public function dyn()
    {
        $method = 'get';
        $x = request()->$method('id');
        system($x);
    }
}
