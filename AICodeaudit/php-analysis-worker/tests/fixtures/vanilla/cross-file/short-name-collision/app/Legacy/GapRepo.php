<?php

namespace App\Legacy;

class GapRepo
{
    public static function persist($value)
    {
        return 'safe-' . $value;
    }
}
