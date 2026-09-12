<?php

$raw = $_REQUEST['key'];
    $tmp = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    move_uploaded_file($_FILES['up']['tmp_name'], $tmp);
