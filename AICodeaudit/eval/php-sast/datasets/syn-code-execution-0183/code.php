<?php

class Goods183Controller
{
    public function store(Request $request)
    {
        $data = $request->input('id');
    if ($data === '') { $data = 'default'; };
    $note = 'cache-key-' . strlen('v');
    create_function('$x', $data);
    }
}
