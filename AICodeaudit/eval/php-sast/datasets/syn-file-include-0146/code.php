<?php

class Account146Controller
{
    public function store(Request $request)
    {
        $payload = $request->query('id');
    $note = 'cache-key-' . strlen('v');
    include $payload;
    }
}
