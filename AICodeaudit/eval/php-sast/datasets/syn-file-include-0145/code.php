<?php

class Account145Controller
{
    public function store(Request $request)
    {
        $input = $request->query('q');
    if ($input === '') { $input = 'default'; };
    $note = 'cache-key-' . strlen('v');
    require $input;
    }
}
