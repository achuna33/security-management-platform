<?php

$raw = $_COOKIE['uid'];
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    mysqli_query($link, $tmp);
