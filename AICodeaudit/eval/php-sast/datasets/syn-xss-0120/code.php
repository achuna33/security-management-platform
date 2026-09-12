<?php

class Goods120Controller
{
    public function store()
    {
        $payload = param('name');
    if ($payload === '') { $payload = 'default'; };
    $list = range(1, 5);
    echo "result: " . $payload;
    }
}
