<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class AuditController
{
    public function index(Request $request)
    {
        $id = $request->input('id');
        return DB::select('select * from audit where id = ' . $id);
    }

    private function legacyQuery(Request $request)
    {
        $id = $request->input('id');
        return DB::select('select * from audit_legacy where id = ' . $id);
    }
}
