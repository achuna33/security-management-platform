<?php
namespace App;

class Child extends Base
{
    protected static function handle($x): void
    {
        mysqli_query($db, 'SELECT ' . $x);
    }
}
