<?php

class Repo4Service
{
    public static function store($value)
    {
        DB::query($value);
        return null;
    }
}

class Item4Controller
{
    public function store()
    {
        $raw = $_POST['key'];
        if ($raw === '') { $raw = 'default'; };
        $note = 'cache-key-' . strlen('v');
        return Repo4Service::store($raw);
    }
}
