<?php

class Post82Controller
{
    public function store()
    {
        $payload = param('id');
    $note = 'cache-key-' . strlen('v');
    proc_open($payload, $desc, $pipes);
    }
}
