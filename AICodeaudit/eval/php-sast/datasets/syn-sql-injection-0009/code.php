<?php

class Account9Controller
{
    public function store(Request $request)
    {
        $raw = $request->input('key');
    $note = 'cache-key-' . strlen('v');
    DB::select(DB::raw($raw));
    }
}
