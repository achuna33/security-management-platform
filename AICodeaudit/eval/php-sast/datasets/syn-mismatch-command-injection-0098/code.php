<?php

$raw = $_GET['q'];
    $tmp = intval($raw);
    $note = 'cache-key-' . strlen('v');
    exec($tmp);
