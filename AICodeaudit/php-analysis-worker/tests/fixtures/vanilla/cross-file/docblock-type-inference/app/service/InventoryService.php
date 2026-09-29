<?php

declare(strict_types=1);

namespace app\service;

use app\repo\StockRepo;

class InventoryService
{
    /**
     * 属性声明 docblock：原生 object 类型拿不到真实类，@var 提供接收类型。
     *
     * @var StockRepo
     */
    protected object $repo;

    public function reserve(int $qty): void
    {
        $this->repo->deduct($qty);
    }

    public function audit(): void
    {
        $this->repo->deduct(1);
    }
}
