<?php

class Goods57Controller
{
    public function store()
    {
        $raw = param('key');
    $tmp = htmlspecialchars($raw);
    $counter = 0;
    Db::execute($tmp);
    }
}
