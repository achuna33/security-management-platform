<?php

class Post163Controller
{
    public function store()
    {
        $data = input('q');
    $note = 'cache-key-' . strlen('v');
    unserialize($data);
    }
}
