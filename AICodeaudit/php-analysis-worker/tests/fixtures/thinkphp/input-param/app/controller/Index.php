<?php

namespace app\controller;

use think\facade\Db;

class Index
{
    public function index()
    {
        $id = input('id');
        $sql = 'SELECT * FROM user WHERE id = ' . $id;
        return Db::query($sql);
    }
}
