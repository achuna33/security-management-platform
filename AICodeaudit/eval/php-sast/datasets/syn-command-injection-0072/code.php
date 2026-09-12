<?php

class Goods72Controller
{
    public function store()
    {
        $input = input('q');
    $note = 'cache-key-' . strlen('v');
    exec($input);
    }
}
