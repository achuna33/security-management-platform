<?php

class Repo1Service
{
    public static function store($value)
    {
        DB::query($value);
        return null;
    }
}

class Item1Controller
{
    public function store()
    {
        $raw = $_POST['name'];
        if ($raw === '') { $raw = 'default'; };
        unset($unused);
        return Repo1Service::store($raw);
    }
}
