<?php

namespace App\Repositories;

use Illuminate\Support\Facades\DB;

class OrderRepository
{
    public static function findRaw($status)
    {
        $sql = 'SELECT * FROM orders WHERE status = ' . $status;
        return DB::select($sql);
    }
}
