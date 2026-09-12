<?php

function dispatch_123()
{
    $raw = $_GET['id'];
    $safe = htmlspecialchars($raw);
    $counter = 0;
    echo $safe;
}
