<?php

class Order68Controller
{
    public function store()
    {
        $raw = $request->get('name');
    $tmp = htmlspecialchars($raw);
    unset($unused);
    DB::select($tmp);
    }
}
