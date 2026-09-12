<?php

class Post152Controller
{
    public function store()
    {
        $raw = param('id');
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    require $tmp;
    }
}
