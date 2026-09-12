<?php

class Repo14Service
{
    public static function store($value)
    {
        Db::execute($value);
        return null;
    }
}

class Item14Controller
{
    public function store()
    {
        $raw = param('uid');
        if ($raw === '') { $raw = 'default'; };
        $counter = 0;
        return Repo14Service::store($raw);
    }
}
