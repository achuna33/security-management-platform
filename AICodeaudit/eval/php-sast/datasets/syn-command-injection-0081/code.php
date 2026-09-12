<?php

$input = $_COOKIE['uid'];
    $note = 'cache-key-' . strlen('v');
    proc_open($input, $desc, $pipes);
