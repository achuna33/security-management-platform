<?php

class Account147Controller
{
    public function store()
    {
        $raw = $request->input('id');
    $safe = basename($raw);
    $counter = 0;
    include $safe;
    }
}
