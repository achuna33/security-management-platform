<?php

class Post103Controller
{
    public function store(Request $request)
    {
        $input = $request->input('q');
    if ($input === '') { $input = 'default'; };
    $list = range(1, 5);
    print $input;
    }
}
