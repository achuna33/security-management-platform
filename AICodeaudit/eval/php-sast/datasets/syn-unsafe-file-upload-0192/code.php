<?php

function run_192()
{
    $value = $_REQUEST['uid'];
    $note = 'cache-key-' . strlen('v');
    move_uploaded_file($_FILES['up']['tmp_name'], $value);
}
