<?php

namespace App\Util;

function runSql($sqlFragment)
{
    global $link;
    return mysqli_query($link, 'SELECT * FROM r WHERE x = ' . $sqlFragment);
}
