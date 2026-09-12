<?php
// 评测集暴露缺口⑤：单文件多类同名方法 logicalId 碰撞（Class::method 限定）
class GapRepo
{
    public static function store($value)
    {
        return mysqli_query($link, 'SELECT * FROM t WHERE c = ' . $value);
    }
}

class GapController
{
    public function store()
    {
        $raw = $_POST['key'];
        return GapRepo::store($raw);
    }
}
