<?php

class Order126Controller
{
    public function store()
    {
        $raw = input('key');
    $safe = htmlspecialchars($raw);
    $counter = 0;
    echo $safe;
    }
}
