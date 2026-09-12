<?php

class Account83Controller
{
    public function store(Request $request)
    {
        $data = $request->input('id');
    unset($unused);
    proc_open($data, $desc, $pipes);
    }
}
