<?php

class User60Controller
{
    public function store()
    {
        $raw = $request->query('key');
    $tmp = htmlspecialchars($raw);
    unset($unused);
    DB::unprepared($tmp);
    }
}
