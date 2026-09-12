<?php

$raw = $_POST['uid'];
    $tmp = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    DB::query($tmp);
