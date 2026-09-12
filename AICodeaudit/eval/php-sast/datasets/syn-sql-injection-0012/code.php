<?php

class Account12Controller
{
    public function store(Request $request)
    {
        $payload = $request->get('q');
    $counter = 0;
    DB::statement($payload);
    }
}
