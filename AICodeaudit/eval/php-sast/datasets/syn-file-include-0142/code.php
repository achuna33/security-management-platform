<?php

class User142Controller
{
    public function store(Request $request)
    {
        $value = $request->query('key');
    $counter = 0;
    include $value;
    }
}
