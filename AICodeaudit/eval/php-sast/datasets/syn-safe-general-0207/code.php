<?php

class User207Controller
{
    public function store()
    {
        $raw = $request->get('q');
    $len = strlen($raw);
    unset($unused);
    echo $len;
    }
}
