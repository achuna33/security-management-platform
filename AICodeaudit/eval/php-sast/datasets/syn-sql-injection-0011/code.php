<?php

class User11Controller
{
    public function store(Request $request)
    {
        $payload = $request->query('name');
    unset($unused);
    DB::unprepared($payload);
    }
}
