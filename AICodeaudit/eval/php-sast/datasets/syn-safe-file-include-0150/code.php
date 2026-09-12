<?php

class Order150Controller
{
    public function store()
    {
        $raw = input('name');
    $safe = basename($raw);
    $note = 'cache-key-' . strlen('v');
    include $safe;
    }
}
