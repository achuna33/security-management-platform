<?php

class Repo16Service
{
    public static function store($value)
    {
        DB::query($value);
        return null;
    }
}

class Item16Controller
{
    public function store()
    {
        $raw = $_COOKIE['name'];
        $counter = 0;
        return Repo16Service::store($raw);
    }
}
