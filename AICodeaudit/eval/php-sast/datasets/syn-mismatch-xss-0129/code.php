<?php

class User129Controller
{
    public function store()
    {
        $raw = $request->input('keyword');
    $tmp = intval($raw);
    unset($unused);
    print $tmp;
    }
}
