<?php

class User153Controller
{
    public function store()
    {
        $raw = $request->get('uid');
    $tmp = htmlspecialchars($raw);
    unset($unused);
    require $tmp;
    }
}
