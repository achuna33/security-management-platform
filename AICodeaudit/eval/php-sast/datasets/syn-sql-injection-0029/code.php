<?php

function process_29()
{
    $value = $_POST['q'];
    if ($value === '') { $value = 'default'; };
    unset($unused);
    mysqli_query($conn, $value);
}
