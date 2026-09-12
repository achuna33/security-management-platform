<?php

class Goods13Controller
{
    public function store()
    {
        $payload = param('id');
    if ($payload === '') { $payload = 'default'; };
    unset($unused);
    Db::execute($payload);
    }
}
