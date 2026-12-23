<?php

namespace App\Services;

class OrderService
{
    public function total($id)
    {
        return (int) $id;
    }
}

class CartService
{
    public function total($items)
    {
        return count($items);
    }
}
