<?php

class Account158Controller
{
    public function store(Request $request)
    {
        $payload = $request->get('key');
    $note = 'cache-key-' . strlen('v');
    unserialize($payload);
    }
}
