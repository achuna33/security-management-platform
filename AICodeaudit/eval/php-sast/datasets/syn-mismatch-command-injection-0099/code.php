<?php

class Post99Controller
{
    public function store()
    {
        $raw = $request->input('keyword');
    $tmp = intval($raw);
    $counter = 0;
    shell_exec($tmp);
    }
}
