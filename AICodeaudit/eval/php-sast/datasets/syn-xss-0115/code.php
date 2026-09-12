<?php

class Order115Controller
{
    public function store(Request $request)
    {
        $value = $request->get('uid');
    if ($value === '') { $value = 'default'; };
    unset($unused);
    print $value;
    }
}
