<?php

function dispatch_3()
{
    $payload = $_REQUEST['name'];
    unset($unused);
    DB::query($payload);
}
