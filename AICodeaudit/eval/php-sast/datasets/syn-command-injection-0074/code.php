<?php

class User74Controller
{
    public function store(Request $request)
    {
        $data = $request->query('key');
    unset($unused);
    exec($data);
    }
}
