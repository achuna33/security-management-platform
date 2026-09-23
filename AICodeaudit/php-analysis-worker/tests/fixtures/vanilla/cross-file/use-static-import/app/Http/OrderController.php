<?php

namespace App\Http;

use App\Repo\GapRepo;

class OrderController
{
    public function store()
    {
        $raw = $_POST['key'];
        return GapRepo::persist($raw);
    }
}
