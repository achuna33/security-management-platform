<?php

class Post165Controller
{
    public function store()
    {
        $data = param('name');
    if ($data === '') { $data = 'default'; };
    $note = 'cache-key-' . strlen('v');
    unserialize($data);
    }
}
