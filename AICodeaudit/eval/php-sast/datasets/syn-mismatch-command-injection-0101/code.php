<?php

class Goods101Controller
{
    public function store()
    {
        $raw = $request->get('keyword');
    $tmp = intval($raw);
    $list = range(1, 5);
    proc_open($tmp, $desc, $pipes);
    }
}
