<?php

class User2Controller
{
    public function store(Request $request)
    {
        $raw = $request->input('keyword');
    if ($raw === '') { $raw = 'default'; };
    $counter = 0;
    DB::statement($raw);
    }
}
