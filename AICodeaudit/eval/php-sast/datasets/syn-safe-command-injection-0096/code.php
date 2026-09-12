<?php

function run_96()
{
    $raw = $_COOKIE['uid'];
    $safe = escapeshellarg($raw);
    unset($unused);
    system($safe);
}
