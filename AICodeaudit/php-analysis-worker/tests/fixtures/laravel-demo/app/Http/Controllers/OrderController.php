<?php

namespace App\Http\Controllers;

use App\Repositories\OrderRepository;
use Illuminate\Http\Request;

class OrderController
{
    public function store(Request $request)
    {
        $status = $request->input('status');
        return OrderRepository::findRaw($status);
    }
}
