<?php

function process_58()
{
    $raw = $_COOKIE['key'];
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    mysqli_query($link, $tmp);
}
