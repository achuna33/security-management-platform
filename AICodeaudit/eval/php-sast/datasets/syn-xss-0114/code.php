<?php

class Order114Controller
{
    public function store(Request $request)
    {
        $payload = $request->get('q');
    $list = range(1, 5);
    echo "result: " . $payload;
    }
}
