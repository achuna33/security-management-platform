<?php

$raw = $_GET['name'];
    $tmp = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    mysqli_query($conn, $tmp);
