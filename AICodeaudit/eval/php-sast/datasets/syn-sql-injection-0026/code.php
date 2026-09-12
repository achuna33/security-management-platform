<?php

$value = $_POST['id'];
    if ($value === '') { $value = 'default'; };
    $counter = 0;
    mysqli_query($link, $value);
