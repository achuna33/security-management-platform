<?php

function dispatch_124()
{
    $raw = $_REQUEST['q'];
    $safe = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    echo $safe;
}
