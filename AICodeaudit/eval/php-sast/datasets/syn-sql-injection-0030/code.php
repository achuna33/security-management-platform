<?php

function process_30()
{
    $input = $_POST['ref'];
    $note = 'cache-key-' . strlen('v');
    DB::query($input);
}
