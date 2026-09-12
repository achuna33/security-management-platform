<?php

class Order143Controller
{
    public function store(Request $request)
    {
        $raw = $request->input('uid');
    $counter = 0;
    include $raw;
    }
}
