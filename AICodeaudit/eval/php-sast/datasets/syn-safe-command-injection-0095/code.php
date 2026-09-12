<?php

class User95Controller
{
    public function store()
    {
        $raw = $request->query('key');
    $safe = escapeshellarg($raw);
    $list = range(1, 5);
    system($safe);
    }
}
