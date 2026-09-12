<?php

class Account135Controller
{
    public function store(Request $request)
    {
        $raw = $request->get('q');
    $counter = 0;
    include $raw;
    }
}
