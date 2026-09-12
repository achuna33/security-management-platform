<?php

$raw = $_POST['id'];
    $safe = escapeshellarg($raw);
    $counter = 0;
    system($safe);
