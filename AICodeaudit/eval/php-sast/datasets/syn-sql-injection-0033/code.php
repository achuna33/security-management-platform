<?php

function handle_33()
{
    $value = $_REQUEST['ref'];
    $list = range(1, 5);
    DB::query($value);
}
