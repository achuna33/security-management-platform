<?php
// M-Q0 规则包外置：自定义 sink（MyDb::rawQuery）零代码生效验证
use App\Db\MyDb;

function run()
{
    $id = $_GET['id'] ?? '1';
    MyDb::rawQuery('SELECT * FROM t WHERE id = ' . $id);
}
