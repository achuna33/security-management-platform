<?php

function dispatch_38()
{
    $input = $_POST['key'];
    if ($input === '') { $input = 'default'; };
    $counter = 0;
    mysqli_query($link, $input);
}
