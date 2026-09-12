<?php

class Post171Controller
{
    public function store()
    {
        $raw = $request->query('q');
    if (!in_array($raw, ALLOWED, true)) { exit(1); };
    $note = 'cache-key-' . strlen('v');
    unserialize($raw);
    }
}
