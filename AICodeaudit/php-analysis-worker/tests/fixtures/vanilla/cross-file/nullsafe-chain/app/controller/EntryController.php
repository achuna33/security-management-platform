<?php
namespace App\Controller;

use App\Service\OrderService;

/**
 * 攻击者视角用例（TODO-065）：刻意以 nullsafe 调用藏污点链——
 * 修复前图侧丢边致 PROVEN 被误降 NOT_REACHABLE（insider 零成本检测绕过通道）。
 */
class EntryController
{
    public function store()
    {
        $svc = new OrderService();
        $svc?->run($_GET['id']);
    }
}
