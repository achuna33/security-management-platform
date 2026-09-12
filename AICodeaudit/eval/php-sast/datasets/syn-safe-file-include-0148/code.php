<?php

class Post148Controller
{
    public function store()
    {
        $raw = input('id');
    $safe = basename($raw);
    $counter = 0;
    include $safe;
    }
}
