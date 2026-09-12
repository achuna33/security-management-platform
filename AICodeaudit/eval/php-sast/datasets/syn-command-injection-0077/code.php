<?php

function process_77()
{
    $value = $_GET['id'];
    if ($value === '') { $value = 'default'; };
    $counter = 0;
    system($value);
}
