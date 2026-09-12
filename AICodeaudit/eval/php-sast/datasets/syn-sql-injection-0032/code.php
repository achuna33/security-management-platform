<?php

class Post32Controller
{
    public function store(Request $request)
    {
        $raw = $request->input('name');
    $list = range(1, 5);
    DB::statement($raw);
    }
}
