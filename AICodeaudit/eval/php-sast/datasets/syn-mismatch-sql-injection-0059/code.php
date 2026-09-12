<?php

class Goods59Controller
{
    public function store()
    {
        $raw = $request->get('keyword');
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    DB::select($tmp);
    }
}
