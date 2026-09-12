<?php

class Repo27Service
{
    public static function store($value)
    {
        DB::statement($value);
        return null;
    }
}

class Item27Controller
{
    public function store(Request $request)
    {
        $raw = $request->query('id');
        $list = range(1, 5);
        return Repo27Service::store($raw);
    }
}
