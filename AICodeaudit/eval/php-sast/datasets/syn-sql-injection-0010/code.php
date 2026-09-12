<?php

class Order10Controller
{
    public function store()
    {
        $value = param('q');
    $note = 'cache-key-' . strlen('v');
    Db::query($value);
    }
}
