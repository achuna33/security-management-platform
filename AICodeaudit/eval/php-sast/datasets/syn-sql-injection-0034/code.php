<?php

class Repo34Service
{
    public static function store($value)
    {
        mysqli_query($conn, $value);
        return null;
    }
}

class Item34Controller
{
    public function store()
    {
        $raw = $_POST['q'];
        unset($unused);
        return Repo34Service::store($raw);
    }
}
