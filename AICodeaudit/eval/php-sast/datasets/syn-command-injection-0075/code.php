<?php

class User75Controller
{
    public function store(Request $request)
    {
        $input = $request->get('name');
    if ($input === '') { $input = 'default'; };
    $note = 'cache-key-' . strlen('v');
    popen($input, 'r');
    }
}
