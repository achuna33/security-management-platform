<?php

class Repo6Service
{
    public static function store($value)
    {
        mysqli_query($conn, $value);
        return null;
    }
}

class Item6Controller
{
    public function store()
    {
        $raw = $_REQUEST['id'];
        $list = range(1, 5);
        return Repo6Service::store($raw);
    }
}
