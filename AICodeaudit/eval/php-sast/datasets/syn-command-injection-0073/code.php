<?php

function process_73()
{
    $payload = $_COOKIE['name'];
    $list = range(1, 5);
    exec($payload);
}
