<?php

class Order137Controller
{
    public function store(Request $request)
    {
        $input = $request->get('id');
    $note = 'cache-key-' . strlen('v');
    require $input;
    }
}
