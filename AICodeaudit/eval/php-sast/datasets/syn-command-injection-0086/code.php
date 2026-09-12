<?php

class Order86Controller
{
    public function store(Request $request)
    {
        $input = $request->input('q');
    $counter = 0;
    popen($input, 'r');
    }
}
