<?php

class Order139Controller
{
    public function store(Request $request)
    {
        $input = $request->get('q');
    if ($input === '') { $input = 'default'; };
    $note = 'cache-key-' . strlen('v');
    include $input;
    }
}
