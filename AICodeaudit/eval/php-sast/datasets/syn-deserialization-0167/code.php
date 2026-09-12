<?php

class Goods167Controller
{
    public function store(Request $request)
    {
        $input = $request->query('q');
    unset($unused);
    unserialize($input);
    }
}
