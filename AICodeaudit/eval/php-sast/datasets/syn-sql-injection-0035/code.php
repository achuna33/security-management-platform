<?php

class Goods35Controller
{
    public function store(Request $request)
    {
        $value = $request->query('keyword');
    if ($value === '') { $value = 'default'; };
    unset($unused);
    DB::statement($value);
    }
}
