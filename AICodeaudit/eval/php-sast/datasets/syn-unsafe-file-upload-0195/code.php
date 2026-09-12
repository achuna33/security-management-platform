<?php

class User195Controller
{
    public function store(Request $request)
    {
        $payload = $request->input('keyword');
    $list = range(1, 5);
    move_uploaded_file($_FILES['up']['tmp_name'], $payload);
    }
}
