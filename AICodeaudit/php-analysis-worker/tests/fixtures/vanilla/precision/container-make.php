<?php
// Q2 服务容器构造点：app(X::class) 注入类型 → 实例方法解析（图侧+污点侧）
interface Repo { public function find($id); }
class DbRepo implements Repo
{
    public function find($id)
    {
        mysqli_query($link, 'SELECT * FROM users WHERE id = ' . $id);
    }
}
function run()
{
    $repo = app(DbRepo::class);
    $repo->find($_GET['id'] ?? '1');
}
