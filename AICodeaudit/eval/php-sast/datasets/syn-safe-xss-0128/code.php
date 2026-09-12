<?php

$raw = $_POST['uid'];
    $safe = htmlspecialchars($raw);
    unset($unused);
    echo $safe;
