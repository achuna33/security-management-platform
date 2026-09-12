<?php

$data = $_GET['ref'];
    if ($data === '') { $data = 'default'; };
    $note = 'cache-key-' . strlen('v');
    DB::query($data);
