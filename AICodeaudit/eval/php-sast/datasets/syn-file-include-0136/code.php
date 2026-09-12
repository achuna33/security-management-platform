<?php

$data = $_REQUEST['ref'];
    if ($data === '') { $data = 'default'; };
    unset($unused);
    require $data;
