<?php

class Post119Controller
{
    public function store(Request $request)
    {
        $value = $request->query('key');
    $counter = 0;
    echo "result: " . $value;
    }
}
