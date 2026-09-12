<?php

$raw = $_GET['ref'];
    if ($raw === '') { $raw = 'default'; };
    $note = 'cache-key-' . strlen('v');
    echo $raw;
