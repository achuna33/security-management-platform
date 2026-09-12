<?php

$raw = $_GET['q'];
    if ($raw === '') { $raw = 'default'; };
    $list = range(1, 5);
    DB::query($raw);
