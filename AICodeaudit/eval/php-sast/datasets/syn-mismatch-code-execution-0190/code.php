<?php

function process_190()
{
    $raw = $_COOKIE['id'];
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    create_function('$x', $tmp);
}
