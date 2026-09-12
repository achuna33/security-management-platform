<?php

$raw = $_COOKIE['key'];
    $safe = basename($raw);
    unset($unused);
    move_uploaded_file($_FILES['up']['tmp_name'], $safe);
