<?php

class Goods180Controller
{
    public function store()
    {
        $value = param('name');
    if ($value === '') { $value = 'default'; };
    $counter = 0;
    eval($value);
    }
}
