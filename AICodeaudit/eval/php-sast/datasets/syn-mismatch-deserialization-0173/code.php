<?php

function run_173()
{
    $raw = $_GET['name'];
    $tmp = intval($raw);
    unset($unused);
    unserialize($tmp);
}
