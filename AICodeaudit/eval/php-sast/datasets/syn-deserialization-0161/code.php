<?php

class User161Controller
{
    public function store()
    {
        $input = param('uid');
    if ($input === '') { $input = 'default'; };
    unset($unused);
    unserialize($input);
    }
}
