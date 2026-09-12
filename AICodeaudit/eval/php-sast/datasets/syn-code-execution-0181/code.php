<?php

class User181Controller
{
    public function store(Request $request)
    {
        $value = $request->input('key');
    if ($value === '') { $value = 'default'; };
    $note = 'cache-key-' . strlen('v');
    eval($value);
    }
}
