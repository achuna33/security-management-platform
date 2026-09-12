<?php

class Post20Controller
{
    public function store()
    {
        $payload = input('q');
    $counter = 0;
    Db::query($payload);
    }
}
