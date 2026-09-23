<?php

namespace App;

class ChildController extends BaseController
{
    public function store()
    {
        $raw = $_POST['id'];
        return $this->runQuery($raw);
    }
}
