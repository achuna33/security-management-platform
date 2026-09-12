<?php

class Account36Controller
{
    public function store(Request $request)
    {
        $value = $request->query('name');
    $list = range(1, 5);
    DB::select($value);
    }
}
