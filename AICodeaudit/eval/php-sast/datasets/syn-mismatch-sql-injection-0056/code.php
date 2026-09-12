<?php

$raw = $_POST['id'];
    $tmp = htmlspecialchars($raw);
    $counter = 0;
    DB::query($tmp);
