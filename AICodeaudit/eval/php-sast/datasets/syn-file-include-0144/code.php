<?php

class Order144Controller
{
    public function store()
    {
        $raw = input('id');
    if ($raw === '') { $raw = 'default'; };
    $list = range(1, 5);
    require $raw;
    }
}
