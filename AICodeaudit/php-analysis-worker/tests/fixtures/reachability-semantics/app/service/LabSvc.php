<?php

namespace app\service;

class LabSvc
{
    // 非 *Controller 类、非 controller 目录：仅能经路由入口到达（M2.2 斜杠 action 解析）
    public function run(): void
    {
        $id = $_GET['id'];
        mysqli_query($db, 'SELECT * FROM t WHERE id = ' . $id);
    }
}
