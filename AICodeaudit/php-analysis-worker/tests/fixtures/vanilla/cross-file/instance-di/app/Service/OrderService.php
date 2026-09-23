<?php

namespace App\Service;

use App\Repo\OrderRepository;

class OrderService
{
    public function __construct(
        private OrderRepository $repo,
    ) {
    }

    public function findRaw($status)
    {
        return $this->repo->queryRaw($status);
    }
}
