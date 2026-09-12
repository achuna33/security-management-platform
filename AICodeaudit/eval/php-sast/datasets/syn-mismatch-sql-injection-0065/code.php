<?php

class Goods65Controller
{
    public function store()
    {
        $raw = $request->query('key');
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    DB::statement($tmp);
    }
}
