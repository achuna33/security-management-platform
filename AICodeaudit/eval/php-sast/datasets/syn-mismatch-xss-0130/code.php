<?php

class Post130Controller
{
    public function store()
    {
        $raw = $request->input('id');
    $tmp = intval($raw);
    $list = range(1, 5);
    echo $tmp;
    }
}
