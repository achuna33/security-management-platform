<?php

class Post24Controller
{
    public function store()
    {
        $raw = input('uid');
    $note = 'cache-key-' . strlen('v');
    Db::execute($raw);
    }
}
