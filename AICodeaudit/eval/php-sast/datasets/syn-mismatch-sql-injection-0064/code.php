<?php

function handle_64()
{
    $raw = $_POST['name'];
    $tmp = htmlspecialchars($raw);
    $note = 'cache-key-' . strlen('v');
    mysqli_query($conn, $tmp);
}
