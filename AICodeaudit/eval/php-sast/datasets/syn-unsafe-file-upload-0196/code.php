<?php

class Post196Controller
{
    public function store(Request $request)
    {
        $value = $request->input('name');
    $list = range(1, 5);
    move_uploaded_file($_FILES['up']['tmp_name'], $value);
    }
}
