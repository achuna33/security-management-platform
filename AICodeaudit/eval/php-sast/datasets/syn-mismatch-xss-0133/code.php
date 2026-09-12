<?php

function dispatch_133()
{
    $raw = $_POST['name'];
    $tmp = intval($raw);
    unset($unused);
    echo "result: " . $tmp;
}
