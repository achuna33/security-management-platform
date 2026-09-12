<?php

function dispatch_125()
{
    $raw = $_POST['name'];
    $safe = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    echo $safe;
}
