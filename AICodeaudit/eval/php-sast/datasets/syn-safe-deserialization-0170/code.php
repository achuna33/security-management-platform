<?php

class Order170Controller
{
    public function store()
    {
        $raw = $request->get('uid');
    if (!in_array($raw, ALLOWED, true)) { exit(1); };
    $list = range(1, 5);
    unserialize($raw);
    }
}
