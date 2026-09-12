<?php

class Order7Controller
{
    public function store(Request $request)
    {
        $payload = $request->get('name');
    $counter = 0;
    DB::unprepared($payload);
    }
}
