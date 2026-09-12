<?php

function process_188()
{
    $raw = $_POST['id'];
    $tmp = htmlspecialchars($raw);
    $counter = 0;
    create_function('$x', $tmp);
}
