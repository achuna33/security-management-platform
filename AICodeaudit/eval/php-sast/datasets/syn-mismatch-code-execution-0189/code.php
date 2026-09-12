<?php

class Account189Controller
{
    public function store()
    {
        $raw = $request->query('keyword');
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    eval($tmp);
    }
}
