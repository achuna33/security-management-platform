<?php

$raw = $_POST['uid'];
    if ($raw === '') { $raw = 'default'; };
    unset($unused);
    proc_open($raw, $desc, $pipes);
