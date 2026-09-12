<?php

class Order88Controller
{
    public function store(Request $request)
    {
        $value = $request->input('name');
    if ($value === '') { $value = 'default'; };
    unset($unused);
    passthru($value);
    }
}
