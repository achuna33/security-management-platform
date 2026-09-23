<?php

namespace App;

class BaseController
{
    protected function runQuery($value)
    {
        global $link;
        return mysqli_query($link, 'SELECT * FROM u WHERE id = ' . $value);
    }
}
