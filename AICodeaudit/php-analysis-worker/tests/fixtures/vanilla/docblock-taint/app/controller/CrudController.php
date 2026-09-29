<?php

declare(strict_types=1);

namespace app\controller;

class CrudController
{
    public function export(): void
    {
        $table = $_GET['t'];
        // 数组实参携带污点（首参为干净字面量）：trace 必须递归数组项找回 source
        \app\lib\Db::query('SELECT 1', [$table]);
    }

    public function fqcnSink(): void
    {
        $id = $_GET['id'];
        // 全限定门面静态调用：sink 键 'db::query' 的短类名回退（此前 FQCN 形态漏检）
        \app\lib\Db::query('SELECT * FROM t WHERE id = ' . $id);
    }
}
