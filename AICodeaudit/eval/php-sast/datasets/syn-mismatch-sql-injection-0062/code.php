<?php

class Account62Controller
{
    public function store()
    {
        $raw = $request->input('id');
    $tmp = htmlspecialchars($raw);
    unset($unused);
    DB::statement($tmp);
    }
}
