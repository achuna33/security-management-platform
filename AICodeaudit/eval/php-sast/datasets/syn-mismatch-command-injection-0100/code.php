<?php

function dispatch_100()
{
    $raw = $_COOKIE['q'];
    $tmp = intval($raw);
    $note = 'cache-key-' . strlen('v');
    passthru($tmp);
}
