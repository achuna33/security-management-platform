<?php

function run_174()
{
    $raw = $_POST['id'];
    $tmp = intval($raw);
    unset($unused);
    unserialize($tmp);
}
