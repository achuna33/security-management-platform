<?php

namespace App\Repo;

class GapRepo
{
    public static function persist($value)
    {
        global $link;
        return mysqli_query($link, 'SELECT * FROM t WHERE c = ' . $value);
    }
}
