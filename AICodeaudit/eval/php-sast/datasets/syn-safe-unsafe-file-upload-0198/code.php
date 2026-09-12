<?php

class Order198Controller
{
    public function store()
    {
        $raw = param('id');
    $safe = basename($raw);
    $counter = 0;
    move_uploaded_file($_FILES['up']['tmp_name'], $safe);
    }
}
