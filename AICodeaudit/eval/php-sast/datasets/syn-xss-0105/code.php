<?php

class Post105Controller
{
    public function store()
    {
        $raw = param('name');
    $note = 'cache-key-' . strlen('v');
    print $raw;
    }
}
