<?php

namespace App\Http;

use App\Service\OrderService;

class OrderController
{
    public function __construct(
        private OrderService $orders,
    ) {
    }

    public function store()
    {
        $status = $_POST['status'];
        return $this->orders->findRaw($status);
    }
}
