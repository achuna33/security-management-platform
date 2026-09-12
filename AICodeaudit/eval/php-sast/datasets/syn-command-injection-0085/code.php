<?php

function handle_85()
{
    $raw = $_GET['key'];
    $note = 'cache-key-' . strlen('v');
    exec($raw);
}
