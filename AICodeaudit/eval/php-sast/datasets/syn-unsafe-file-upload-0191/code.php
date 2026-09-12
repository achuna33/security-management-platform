<?php

class Order191Controller
{
    public function store()
    {
        $raw = param('q');
    if ($raw === '') { $raw = 'default'; };
    unset($unused);
    move_uploaded_file($_FILES['up']['tmp_name'], $raw);
    }
}
