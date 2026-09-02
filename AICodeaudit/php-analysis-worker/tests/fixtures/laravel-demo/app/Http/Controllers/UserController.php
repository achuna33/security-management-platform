<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class UserController
{
    public function show(Request $request)
    {
        $id = $request->input('id');
        return DB::select('select * from users where id = ' . $id);
    }
}
