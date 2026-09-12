<?php

$raw = $_REQUEST['key'];
    $safe = escapeshellarg($raw);
    $counter = 0;
    system($safe);
