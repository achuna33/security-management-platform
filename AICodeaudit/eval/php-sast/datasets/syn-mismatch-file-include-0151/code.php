<?php

class User151Controller
{
    public function store()
    {
        $raw = input('name');
    $tmp = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    include_once $tmp;
    }
}
