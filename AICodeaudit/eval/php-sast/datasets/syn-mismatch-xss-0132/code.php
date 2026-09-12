<?php

class Goods132Controller
{
    public function store()
    {
        $raw = $request->get('q');
    $tmp = intval($raw);
    unset($unused);
    echo $tmp;
    }
}
