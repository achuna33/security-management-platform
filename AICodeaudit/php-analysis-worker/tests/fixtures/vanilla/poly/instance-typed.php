<?php
// M-P1 实例类型推断（$v = new X 赋值点）：精确解析目标方法
class Repo
{
    public function find($id)
    {
        mysqli_query($link, 'SELECT * FROM users WHERE id = ' . $id);
    }
}

function run()
{
    $repo = new Repo();
    $repo->find($_GET['id'] ?? '1');
}
