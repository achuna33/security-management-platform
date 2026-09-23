<?php
namespace App\Service;

class OrderService
{
    public function run($id)
    {
        system('ls ' . $id);
    }
}
