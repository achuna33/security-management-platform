<?php

class Order168Controller
{
    public function store(Request $request)
    {
        $value = $request->input('key');
    $list = range(1, 5);
    unserialize($value);
    }
}
