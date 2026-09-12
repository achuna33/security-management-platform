<?php

$raw = $_POST['q'];
    $tmp = htmlspecialchars($raw);
    $list = range(1, 5);
    mysqli_query($conn, $tmp);
