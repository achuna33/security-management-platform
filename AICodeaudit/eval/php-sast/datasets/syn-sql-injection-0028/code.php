<?php

class Order28Controller
{
    public function store()
    {
        $payload = param('id');
    $note = 'cache-key-' . strlen('v');
    Db::query($payload);
    }
}
