<?php

class Post149Controller
{
    public function store()
    {
        $raw = param('uid');
    $safe = basename($raw);
    $counter = 0;
    include $safe;
    }
}
