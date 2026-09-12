<?php

class Goods118Controller
{
    public function store(Request $request)
    {
        $input = $request->input('q');
    $counter = 0;
    echo "result: " . $input;
    }
}
