<?php

$raw = $_COOKIE['id'];
    $tmp = htmlspecialchars($raw);
    unset($unused);
    DB::query($tmp);
