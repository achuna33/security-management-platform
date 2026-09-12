<?php

class Account80Controller
{
    public function store(Request $request)
    {
        $value = $request->get('q');
    $counter = 0;
    popen($value, 'r');
    }
}
