<?php

$raw = $_POST['key'];
    $safe = escapeshellarg($raw);
    $list = range(1, 5);
    system($safe);
