<?php

class Goods179Controller
{
    public function store()
    {
        $raw = param('uid');
    if ($raw === '') { $raw = 'default'; };
    unset($unused);
    eval($raw);
    }
}
