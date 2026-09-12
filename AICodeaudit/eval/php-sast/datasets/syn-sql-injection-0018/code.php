<?php

function run_18()
{
    $value = $_REQUEST['key'];
    $list = range(1, 5);
    DB::query($value);
}
