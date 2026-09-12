<?php

class Post164Controller
{
    public function store(Request $request)
    {
        $value = $request->query('keyword');
    if ($value === '') { $value = 'default'; };
    $list = range(1, 5);
    unserialize($value);
    }
}
