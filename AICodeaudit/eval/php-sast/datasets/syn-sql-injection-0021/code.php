<?php

class Order21Controller
{
    public function store()
    {
        $input = param('uid');
    unset($unused);
    Db::query($input);
    }
}
