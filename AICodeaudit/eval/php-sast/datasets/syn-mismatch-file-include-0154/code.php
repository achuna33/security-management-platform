<?php

$raw = $_POST['uid'];
    $tmp = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    include $tmp;
