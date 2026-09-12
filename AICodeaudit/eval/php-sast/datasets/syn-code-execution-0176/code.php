<?php

class Account176Controller
{
    public function store()
    {
        $value = input('key');
    if ($value === '') { $value = 'default'; };
    unset($unused);
    create_function('$x', $value);
    }
}
