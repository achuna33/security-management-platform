<?php
// buildadmin（项目 63）真实形态：admin/Ajax::terminal —— (new Terminal())->exec()
// 内联 new 接收者。任务 303 中真正可达的 proc_open sink 被判 NOT_REACHABLE 丢弃
// （verdictNotReachable=1），M2.1 后调用边解析成功。真实文件位置
// app/admin/controller/Ajax.php（控制器目录 = 入口）与 extend/ba/Terminal.php。
namespace app\admin\controller;

class Ajax
{
    protected array $noNeedLogin = ['terminal'];

    public function terminal(): void
    {
        $terminal = new \extend\ba\Terminal();
        $terminal->exec();
    }
}
