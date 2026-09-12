<?php

class Repo31Service
{
    public static function store($value)
    {
        DB::query($value);
        return null;
    }
}

class Item31Controller
{
    public function store()
    {
        $raw = $_GET['key'];
        if ($raw === '') { $raw = 'default'; };
        $counter = 0;
        return Repo31Service::store($raw);
    }
}
