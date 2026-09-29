<?php

declare(strict_types=1);

namespace app\controller;

use app\service\InventoryService;

/**
 * 框架注入属性（无赋值语句）：类级 @property 提供接收类型。
 *
 * @property InventoryService $inventory
 */
class OrderController
{
    protected object $inventory;

    public function store(): void
    {
        $this->inventory->reserve(2);
        $svc = $this->makeService();
        $svc->audit();
    }

    /**
     * 原生返回类型 object，真实类型在 @return docblock。
     *
     * @return InventoryService
     */
    public function makeService(): object
    {
        return new InventoryService();
    }
}
