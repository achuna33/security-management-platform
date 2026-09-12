<?php

class Account15Controller
{
    public function store(Request $request)
    {
        $raw = $request->query('key');
    if ($raw === '') { $raw = 'default'; };
    $list = range(1, 5);
    DB::select(DB::raw($raw));
    }
}
