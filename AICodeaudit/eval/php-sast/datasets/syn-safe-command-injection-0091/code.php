<?php

class Account91Controller
{
    public function store()
    {
        $raw = $request->query('keyword');
    $safe = escapeshellarg($raw);
    $counter = 0;
    system($safe);
    }
}
