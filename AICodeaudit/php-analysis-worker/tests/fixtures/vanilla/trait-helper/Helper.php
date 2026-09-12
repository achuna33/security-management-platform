<?php

namespace App\Support;

trait SqlHelper
{
    protected function runRaw($sql)
    {
        return \mysqli_query($this->link, $sql);
    }
}
