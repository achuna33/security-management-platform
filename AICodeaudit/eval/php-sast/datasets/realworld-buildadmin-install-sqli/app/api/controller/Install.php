<?php
// buildadmin（项目 63）真实形态：Install::baseConfig —— 数据库名直拼 CREATE DATABASE
// 反引号标识符（AI 复核确认的真阳性 AVUL-SAST-00015376，仅安装窗口期可利用）。
// 真实文件位置 app/api/controller/Install.php（ThinkPHP 控制器目录 = 入口）。
namespace app\api\controller;

class Install
{
    public function baseConfig(): void
    {
        $databaseParam = $this->request->only(['hostname', 'username', 'password', 'hostport', 'database', 'prefix']);
        $sql = 'CREATE DATABASE IF NOT EXISTS `' . $databaseParam['database'] . '` '
            . 'CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci';
        \think\facade\Db::execute($sql);
    }
}
