<?php

class Repo39Service
{
    public static function store($value)
    {
        mysqli_query($conn, $value);
        return null;
    }
}

class Item39Controller
{
    public function store()
    {
        $raw = $_COOKIE['key'];
        $counter = 0;
        return Repo39Service::store($raw);
    }
}
