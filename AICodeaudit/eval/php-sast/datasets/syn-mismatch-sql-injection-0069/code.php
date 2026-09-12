<?php

class Order69Controller
{
    public function store()
    {
        $raw = $request->get('key');
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    DB::select(DB::raw($tmp));
    }
}
