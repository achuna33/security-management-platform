<?php

class User169Controller
{
    public function store()
    {
        $raw = $request->get('key');
    if (!in_array($raw, ALLOWED, true)) { exit(1); };
    $note = 'cache-key-' . strlen('v');
    unserialize($raw);
    }
}
