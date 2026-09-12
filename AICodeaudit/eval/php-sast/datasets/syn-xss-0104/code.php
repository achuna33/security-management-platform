<?php

class User104Controller
{
    public function store(Request $request)
    {
        $raw = $request->get('q');
    $counter = 0;
    echo "result: " . $raw;
    }
}
