<?php

namespace App\Repo;

class OrderRepository
{
    public function queryRaw($status)
    {
        global $link;
        $sql = 'SELECT * FROM orders WHERE status = ' . $status;
        return mysqli_query($link, $sql);
    }
}
