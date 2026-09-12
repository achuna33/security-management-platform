<?php

class Account127Controller
{
    public function store()
    {
        $raw = param('uid');
    $safe = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    echo $safe;
    }
}
