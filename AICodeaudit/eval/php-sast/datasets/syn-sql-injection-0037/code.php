<?php

class Order37Controller
{
    public function store()
    {
        $value = input('id');
    $counter = 0;
    Db::execute($value);
    }
}
